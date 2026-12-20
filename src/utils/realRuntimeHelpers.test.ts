import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import {
  buildSafeGatewayTargetUrl,
  hashApiKeySha256,
  hashOAuthSecret,
  parsePrometheusMetrics,
  signJwtHs256,
  verifyOAuthSecret,
} from './realRuntimeHelpers';

test('hashOAuthSecret and verifyOAuthSecret match Rust sha256_salted_v1 format', () => {
  const secret = 'ag_sec_0123456789abcdef0123456789abcdef';
  const hashed = hashOAuthSecret(secret, 'aabbccddeeff0011');
  assert.equal(hashed.scheme, 'sha256_salted_v1');
  assert.ok(hashed.formatted.startsWith('sha256_salted_v1$aabbccddeeff0011$'));
  assert.equal(verifyOAuthSecret(secret, hashed.formatted), true);
  assert.equal(verifyOAuthSecret('wrong-secret', hashed.formatted), false);
  assert.equal(verifyOAuthSecret(secret, 'plain$salt$bad'), false);
});

test('hashApiKeySha256 produces deterministic 64-char hex digest', () => {
  const digest = hashApiKeySha256('ag_key_test_123');
  assert.equal(digest.length, 64);
  assert.equal(digest, crypto.createHash('sha256').update('ag_key_test_123').digest('hex'));
});

test('signJwtHs256 produces verifiable 3-part HS256 JWT', () => {
  const key = 'super-secret-hs256-key-for-testing';
  const token = signJwtHs256(
    { sub: 'cli_123', tenant_id: 'onemarket', scope: 'api:read', iat: 1000, exp: 4600 },
    key
  );
  const parts = token.split('.');
  assert.equal(parts.length, 3);
  const expectedSig = crypto
    .createHmac('sha256', key)
    .update(`${parts[0]}.${parts[1]}`)
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
  assert.equal(parts[2], expectedSig);

  const decodedPayload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  assert.equal(decodedPayload.tenant_id, 'onemarket');
  assert.equal(decodedPayload.scope, 'api:read');
});

test('parsePrometheusMetrics parses counters and labeled request series', () => {
  const sample = `
# HELP aegis_requests_total Total gateway HTTP requests
# TYPE aegis_requests_total counter
aegis_requests_total{tenant="onemarket",route_template="/t/onemarket/orders",status="200"} 42
aegis_requests_total{tenant="onemarket",route_template="/t/onemarket/orders",status="429"} 3
aegis_rate_limited_total 7
aegis_circuit_open_total 1
aegis_access_log_dropped_total 0
`;
  const parsed = parsePrometheusMetrics(sample);
  assert.equal(parsed.totalRequests, 45);
  assert.equal(parsed.rateLimitedTotal, 7);
  assert.equal(parsed.circuitOpenTotal, 1);
  assert.equal(parsed.droppedLogsTotal, 0);
  assert.equal(parsed.requests.length, 2);
  assert.equal(parsed.requests[0].tenant, 'onemarket');
});

test('buildSafeGatewayTargetUrl allows valid relative paths and blocks escapes', () => {
  const ok = buildSafeGatewayTargetUrl(
    'https://api-gateway.arahint.id',
    '/t/onemarket/market-api',
    '/v1/quotes?symbol=BBCA'
  );
  assert.equal(ok, 'https://api-gateway.arahint.id/t/onemarket/market-api/v1/quotes?symbol=BBCA');

  assert.throws(() =>
    buildSafeGatewayTargetUrl('https://api-gateway.arahint.id', '/t/onemarket/api', 'http://169.254.169.254/latest')
  );
  assert.throws(() =>
    buildSafeGatewayTargetUrl('https://api-gateway.arahint.id', '/t/onemarket/api', '//evil.example/steal')
  );
  assert.throws(() =>
    buildSafeGatewayTargetUrl('https://api-gateway.arahint.id', '/t/onemarket/api', '/../../etc/passwd')
  );
  assert.throws(() =>
    buildSafeGatewayTargetUrl('https://api-gateway.arahint.id', '/t/onemarket/api', '/ok\r\nX-Injected: 1')
  );
});
