import { PolicyPluginDefinition } from '../types/gateway';

export const GRAVITEE_POLICY_CATALOG: PolicyPluginDefinition[] = [
  // === TRANSFORMATION & FORMAT CONVERTERS ===
  {
    id: 'json-to-xml',
    name: 'JSON to XML',
    category: 'Transformation',
    phases: ['REQUEST', 'RESPONSE', 'PUBLISH', 'SUBSCRIBE'],
    isFormatConverter: true,
    version: '2.4.0',
    shortDescription:
      'Convert JSON request, response, or async event payloads into XML with configurable root element & encoding.',
    defaultConfig: {
      rootElement: 'AegisPayload',
      encoding: 'UTF-8',
      overrideContentType: true,
    },
    sampleInput: JSON.stringify(
      {
        transactionId: 'trx_994821',
        amount: 250000,
        currency: 'IDR',
        merchant: { id: 'm_001', region: 'ap-southeast-1' },
      },
      null,
      2
    ),
  },
  {
    id: 'xml-to-json',
    name: 'XML to JSON',
    category: 'Transformation',
    phases: ['REQUEST', 'RESPONSE', 'PUBLISH', 'SUBSCRIBE'],
    isFormatConverter: true,
    version: '2.3.1',
    shortDescription:
      'Parse incoming SOAP/XML documents into normalized JSON objects for downstream REST or Kafka consumers.',
    defaultConfig: {
      preserveAttributes: true,
      stripNamespace: true,
      overrideContentType: true,
    },
    sampleInput: `<PaymentResponse>\n  <status>SETTLED</status>\n  <amount>250000</amount>\n  <currency>IDR</currency>\n  <reference>QRIS-88201</reference>\n</PaymentResponse>`,
  },
  {
    id: 'json-to-json',
    name: 'JSON to JSON (JOLT)',
    category: 'Transformation',
    phases: ['REQUEST', 'RESPONSE', 'PUBLISH', 'SUBSCRIBE'],
    isFormatConverter: true,
    version: '3.1.0',
    shortDescription:
      'Reshape, rename, and enrich JSON structures using Gravitee JOLT shift/default transformation specifications.',
    defaultConfig: {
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
              gateway: 'Arahint-Gateway-Pingora',
              quantumSafe: true,
            },
          },
        ],
        null,
        2
      ),
    },
    sampleInput: JSON.stringify(
      {
        transactionId: 'trx_994821',
        amount: 250000,
        currency: 'IDR',
      },
      null,
      2
    ),
  },
  {
    id: 'avro-to-json',
    name: 'AVRO to JSON',
    category: 'Transformation',
    phases: ['PUBLISH', 'SUBSCRIBE', 'REQUEST', 'RESPONSE'],
    enterprise: true,
    isFormatConverter: true,
    version: '4.2.0',
    shortDescription:
      'Deserialize binary Apache Avro event messages into readable JSON using a Confluent/Gravitee Schema Registry.',
    defaultConfig: {
      schemaRegistryResource: 'confluent-schema-registry',
      subject: 'payments.qris.v2-value',
      serializationFormat: 'CONFLUENT_WIRE_FORMAT',
    },
    sampleInput: JSON.stringify(
      {
        __avro_magic_byte: '0x00',
        __schema_id: 42,
        payload: { eventId: 'evt_771', status: 'CLEARED', amount: 250000 },
      },
      null,
      2
    ),
  },
  {
    id: 'json-to-avro',
    name: 'JSON to AVRO',
    category: 'Transformation',
    phases: ['PUBLISH', 'SUBSCRIBE', 'REQUEST'],
    enterprise: true,
    isFormatConverter: true,
    version: '4.2.0',
    shortDescription:
      'Validate and serialize JSON messages into compact binary Avro wire format before publishing to Kafka/Pulsar.',
    defaultConfig: {
      schemaRegistryResource: 'confluent-schema-registry',
      subject: 'payments.qris.v2-value',
      strictSchemaValidation: true,
    },
    sampleInput: JSON.stringify(
      { eventId: 'evt_771', status: 'CLEARED', amount: 250000 },
      null,
      2
    ),
  },
  {
    id: 'protobuf-to-json',
    name: 'Protobuf to JSON',
    category: 'Transformation',
    phases: ['REQUEST', 'RESPONSE', 'PUBLISH', 'SUBSCRIBE'],
    enterprise: true,
    isFormatConverter: true,
    version: '1.8.0',
    shortDescription:
      'Transcode gRPC / Protocol Buffers binary frames into JSON payloads inside Pingora zero-copy streams.',
    defaultConfig: {
      protoPackage: 'aegis.clearing.v2',
      messageType: 'AuthorizePaymentResponse',
      emitDefaultValues: true,
    },
    sampleInput: JSON.stringify(
      {
        protoMessage: 'aegis.clearing.v2.AuthorizePaymentResponse',
        fields: { tx_id: 'trx_994821', approved: true, clearing_ms: 4 },
      },
      null,
      2
    ),
  },
  {
    id: 'policy-assign-content',
    name: 'Assign Content',
    category: 'Transformation',
    phases: ['REQUEST', 'RESPONSE', 'PUBLISH', 'SUBSCRIBE'],
    isFormatConverter: true,
    version: '2.2.0',
    shortDescription:
      'Overwrite or wrap body content using Freemarker & Gravitee Expression Language ({#request.content}, {#properties}).',
    defaultConfig: {
      contentType: 'application/json',
      template:
        '{\n  "envelope": "aegisgate-v4",\n  "timestamp": "{#now}",\n  "data": {#content}\n}',
    },
    sampleInput: JSON.stringify({ transactionId: 'trx_994821', status: 'OK' }, null, 2),
  },
  {
    id: 'transform-headers',
    name: 'Transform Headers',
    category: 'Transformation',
    phases: ['REQUEST', 'RESPONSE', 'PUBLISH', 'SUBSCRIBE'],
    isFormatConverter: true,
    version: '1.11.0',
    shortDescription:
      'Add, update, whitelist, or remove HTTP & message metadata headers using Gravitee Expression Language.',
    defaultConfig: {
      addHeaders: 'X-Aegis-Pipeline=v4-policy-studio, X-PQC-Suite=X25519MLKEM768',
      removeHeaders: 'X-Powered-By, Server',
    },
    sampleInput: JSON.stringify(
      { 'Content-Type': 'application/json', 'X-Powered-By': 'Internal-Backend', Server: 'nginx' },
      null,
      2
    ),
  },
  {
    id: 'transform-queryparams',
    name: 'Transform Query Parameters',
    category: 'Transformation',
    phases: ['REQUEST'],
    version: '1.6.0',
    shortDescription:
      'Add, rewrite, or strip incoming query string parameters before forwarding requests to upstream backends.',
    defaultConfig: {
      addParams: 'tenant={#context.attributes["tenant"]}',
      removeParams: 'debug_token',
    },
  },
  {
    id: 'xslt',
    name: 'XSLT Transformation',
    category: 'Transformation',
    phases: ['REQUEST', 'RESPONSE'],
    isFormatConverter: true,
    version: '2.0.1',
    shortDescription:
      'Apply XSLT stylesheets to convert legacy ISO-20022 or SOAP XML payloads into target XML schemas.',
    defaultConfig: {
      stylesheetName: 'iso20022-to-internal.xsl',
      indentOutput: true,
    },
    sampleInput: `<Document><TxId>trx_994821</TxId><Amt Ccy="IDR">250000</Amt></Document>`,
  },

  // === SECURITY ===
  {
    id: 'oauth2',
    name: 'OAuth2',
    category: 'Security',
    phases: ['REQUEST'],
    version: '2.1.0',
    shortDescription:
      'Introspect OAuth2 Bearer tokens against an OAuth2 resource server and enforce required scopes.',
    defaultConfig: {
      oauthResource: 'aegis-oauth2-idp',
      requiredScopes: 'payments:write, clearing:read',
      extractPayload: true,
    },
  },
  {
    id: 'jwt',
    name: 'JSON Web Tokens (JWT)',
    category: 'Security',
    phases: ['REQUEST'],
    version: '4.1.0',
    shortDescription:
      'Validate JWT signatures (RS256, ES384, or Quantum-Safe ML-DSA-65) via JWKS URL with zero upstream roundtrip.',
    defaultConfig: {
      signatureAlgorithm: 'ML-DSA-65 / RS256',
      jwksUrl: 'https://idp.aegisgate.internal/.well-known/jwks.json',
      propagateAuthHeader: false,
    },
  },
  {
    id: 'pqc-mtls-verify',
    name: 'Post-Quantum mTLS Verify',
    category: 'Security',
    phases: ['REQUEST', 'PUBLISH', 'SUBSCRIBE'],
    enterprise: true,
    version: '1.0.0',
    shortDescription:
      'Enforce NIST FIPS 203 (ML-KEM-768/1024) TLS handshake and verify SPIFFE X.509 mTLS peer identity.',
    defaultConfig: {
      minKeyExchange: 'X25519MLKEM768',
      spiffeTrustDomain: 'spiffe://aegisgate.mesh',
      rejectClassicalTls: true,
    },
  },
  {
    id: 'mobile-app-attestation',
    name: 'Mobile App Attestation',
    category: 'Security',
    phases: ['REQUEST'],
    enterprise: true,
    version: '1.2.0',
    shortDescription:
      'Verify genuine Android (Google Play Integrity API) and iOS (Apple App Attest) mobile binaries with Redis single-use challenge nonces.',
    defaultConfig: {
      mode: 'enforce',
      androidPackage: 'id.finpay.mobile',
      requireStrongIntegrity: true,
      iosTeamId: '9A8B7C6D5E',
      iosBundleId: 'id.finpay.mobile.ios',
      nonceTtlSec: 180,
    },
  },
  {
    id: 'ip-filtering',
    name: 'IP Filtering',
    category: 'Security',
    phases: ['REQUEST'],
    version: '1.9.0',
    shortDescription:
      'Allow or block traffic by CIDR ranges using X-Forwarded-For or Pingora socket peer address.',
    defaultConfig: {
      whitelistCidrs: '10.24.0.0/16, 172.16.0.0/12',
      blacklistCidrs: '',
      matchXForwardedFor: true,
    },
  },
  {
    id: 'json-threat-protection',
    name: 'JSON Threat Protection',
    category: 'Security',
    phases: ['REQUEST', 'PUBLISH'],
    version: '1.5.0',
    shortDescription:
      'Protect backend parsers from deeply nested JSON bombs, oversized arrays, and malicious property counts.',
    defaultConfig: {
      maxDepth: 12,
      maxObjectEntryCount: 64,
      maxStringLength: 4096,
    },
  },

  // === TRAFFIC SHAPING ===
  {
    id: 'rate-limit',
    name: 'Rate Limit',
    category: 'Traffic Shaping',
    phases: ['REQUEST', 'PUBLISH'],
    version: '2.5.0',
    shortDescription:
      'Throttle request bursts per second/minute using Pingora lock-free atomic sliding windows.',
    defaultConfig: {
      limit: 600,
      periodTime: 1,
      periodTimeUnit: 'MINUTES',
      keyExpression: "{#request.headers['X-Tenant-Id']}",
    },
  },
  {
    id: 'quota',
    name: 'Quota',
    category: 'Traffic Shaping',
    phases: ['REQUEST'],
    version: '2.5.0',
    shortDescription:
      'Enforce long-term API consumption quotas (hourly, daily, or monthly) backed by Redis cluster.',
    defaultConfig: {
      limit: 250000,
      periodTime: 1,
      periodTimeUnit: 'DAYS',
      addHeaders: true,
    },
  },
  {
    id: 'spike-arrest',
    name: 'Spike Arrest',
    category: 'Traffic Shaping',
    phases: ['REQUEST', 'PUBLISH'],
    version: '2.1.0',
    shortDescription:
      'Smooth sudden traffic spikes into evenly paced time slices to protect upstream connection pools.',
    defaultConfig: {
      limit: 120,
      periodTime: 10,
      periodTimeUnit: 'SECONDS',
    },
  },
  {
    id: 'cache',
    name: 'Cache',
    category: 'Traffic Shaping',
    phases: ['REQUEST', 'RESPONSE'],
    version: '1.17.0',
    shortDescription:
      'Cache idempotent GET responses inside Pingora shared memory or Redis cache resource.',
    defaultConfig: {
      cacheResource: 'redis-edge-cache',
      timeToLiveSeconds: 60,
      keyExpression: '{#request.path}?{#request.params}',
    },
  },

  // === ROUTING & SCRIPTING ===
  {
    id: 'dynamic-routing',
    name: 'Dynamic Routing',
    category: 'Routing & Scripting',
    phases: ['REQUEST'],
    version: '1.14.0',
    shortDescription:
      'Rewrite upstream paths or route dynamically to canary/regional pools based on headers or EL rules.',
    defaultConfig: {
      pattern: '/v2/payments/(.*)',
      targetUrl: "{#endpoints['primary']}/clearing/{#group[0]}",
    },
  },
  {
    id: 'mock',
    name: 'Mock',
    category: 'Routing & Scripting',
    phases: ['REQUEST'],
    version: '1.15.0',
    shortDescription:
      'Return synthetic HTTP status, headers, and mock JSON/XML payloads directly from the gateway edge.',
    defaultConfig: {
      statusCode: 200,
      contentType: 'application/json',
      content: '{"mocked": true, "status": "OK"}',
    },
  },
  {
    id: 'rust-wasm-filter',
    name: 'WASM / Rust Filter',
    category: 'Routing & Scripting',
    phases: ['REQUEST', 'RESPONSE', 'PUBLISH', 'SUBSCRIBE'],
    enterprise: true,
    version: '1.2.0',
    shortDescription:
      'Run sandboxed WebAssembly (WASI) or native Rust Pingora filter hooks at microsecond latency.',
    defaultConfig: {
      wasmModuleUri: 'oci://ghcr.io/aegisgate/filters/iso8583-bridge:v1.2',
      entrypointFn: 'on_http_body',
      maxMemoryMb: 16,
    },
  },
];

export function getPolicyPluginById(pluginId: string): PolicyPluginDefinition | undefined {
  return GRAVITEE_POLICY_CATALOG.find((p) => p.id === pluginId);
}
