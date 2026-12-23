import assert from 'node:assert/strict';
import test from 'node:test';
import {
  classifyPgError,
  deriveUpstreamPoolEntry,
  isValidUuid,
  normalizeContextPath,
  normalizePqcProfile,
  normalizeSlug,
  resolveServerRole,
  sanitizeProductionPolicy,
  sanitizeServicePatch,
  stripOuterQuotes,
  validateTenantInput,
} from './controlPlanePayload';

test('deriveUpstreamPoolEntry extracts Pingora host:port cleanly from URLs', () => {
  assert.equal(deriveUpstreamPoolEntry('https://api.example.com/v1'), 'api.example.com:443');
  assert.equal(deriveUpstreamPoolEntry('http://onemarket-api:8080/api'), 'onemarket-api:8080');
  assert.equal(deriveUpstreamPoolEntry('host.docker.internal:9001'), 'host.docker.internal:9001');
  assert.equal(deriveUpstreamPoolEntry('javascript:alert(1)'), null);
  assert.equal(deriveUpstreamPoolEntry(''), null);
});

test('deriveUpstreamPoolEntry blocks SSRF targets (loopback, private, link-local, metadata)', () => {
  assert.equal(deriveUpstreamPoolEntry('http://127.0.0.1:8080'), null);
  assert.equal(deriveUpstreamPoolEntry('http://localhost:8080'), null);
  assert.equal(deriveUpstreamPoolEntry('http://10.0.0.5:9000'), null);
  assert.equal(deriveUpstreamPoolEntry('http://172.16.4.2:9000'), null);
  assert.equal(deriveUpstreamPoolEntry('http://192.168.1.10:9000'), null);
  assert.equal(deriveUpstreamPoolEntry('http://169.254.169.254/latest/meta-data'), null);
  assert.equal(deriveUpstreamPoolEntry('http://[::1]:8080'), null);
  assert.equal(deriveUpstreamPoolEntry('http://[fd00::1]:8080'), null);
});

test('normalizeSlug and normalizeContextPath produce safe gateway paths', () => {
  assert.equal(normalizeSlug('OneMarket API v2!'), 'onemarket-api-v2');
  assert.equal(normalizeSlug('   ', 'fallback'), 'fallback');
  assert.equal(normalizeContextPath('arahint', 'onemarket'), '/t/arahint/onemarket');
  assert.equal(normalizeContextPath('arahint', 'onemarket', '/api/onemarket/'), '/api/onemarket');
});

test('validateTenantInput clamps RPM, normalizes PQC profile, and rejects empty name', () => {
  const bad = validateTenantInput({ name: '   ' });
  assert.equal(bad.ok, false);

  const ok = validateTenantInput({
    name: 'Arahint Hub',
    plan: 'enterprise',
    pqcProfile: 'hybrid_mlkem768',
    rateLimitRpm: Number.NaN,
  });
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.data.slug, 'arahint-hub');
    assert.equal(ok.data.pqcProfile, 'hybrid_x25519_mlkem768');
    assert.equal(ok.data.rateLimitRpm, 600);
  }
});

test('sanitizeServicePatch filters invalid enums and recalculates upstreamPool on URL change', () => {
  const patch = sanitizeServicePatch({
    status: 'paused',
    loadBalancerAlgo: 'invalid_algo',
    rateLimitRpm: 5000,
    upstreamBaseUrl: 'http://onemarket-axum:8088/api/v1',
  });
  assert.equal(patch.status, 'paused');
  assert.equal(patch.loadBalancerAlgo, undefined);
  assert.equal(patch.rateLimitRpm, 5000);
  assert.deepEqual(patch.upstreamPool, ['onemarket-axum:8088']);
});

test('resolveServerRole enforces Google SSO strict readonly and password admin RBAC', () => {
  assert.deepEqual(
    resolveServerRole({ signInProvider: 'google.com', emailVerified: true, isRegisteredAdmin: true }),
    { role: 'readonly', provider: 'google', canMutate: false }
  );
  assert.deepEqual(
    resolveServerRole({ signInProvider: 'password', emailVerified: true, isRegisteredAdmin: true }),
    { role: 'admin', provider: 'password', canMutate: true }
  );
  assert.deepEqual(
    resolveServerRole({ signInProvider: 'password', emailVerified: true, isRegisteredAdmin: false }),
    { role: 'readonly', provider: 'password', canMutate: false }
  );
  assert.deepEqual(
    resolveServerRole({ signInProvider: 'password', emailVerified: false, isRegisteredAdmin: true }),
    { role: 'readonly', provider: 'password', canMutate: false }
  );
});

test('normalizePqcProfile and isValidUuid validate edge cases', () => {
  assert.equal(normalizePqcProfile('strict_mlkem1024'), 'strict_mlkem1024');
  assert.equal(normalizePqcProfile('unknown'), 'hybrid_x25519_mlkem768');
  assert.equal(isValidUuid('550e8400-e29b-41d4-a716-446655440000'), true);
  assert.equal(isValidUuid('ten_not_a_uuid'), false);
});

test('stripOuterQuotes cleans quoted env values and classifyPgError maps common codes without leaking secrets', () => {
  assert.equal(stripOuterQuotes('  "postgres://u:p@h:5432/db"  '), 'postgres://u:p@h:5432/db');
  assert.equal(stripOuterQuotes("'redis://host.docker.internal:6379'"), 'redis://host.docker.internal:6379');
  assert.equal(stripOuterQuotes('postgres://u:p@h/db'), 'postgres://u:p@h/db');

  const refused = classifyPgError({ code: 'ECONNREFUSED', message: 'connect ECONNREFUSED 127.0.0.1:5432' });
  assert.equal(refused.code, 'ECONNREFUSED');
  assert.match(refused.hint, /host\.docker\.internal/);

  const auth = classifyPgError({ code: '28P01', message: 'password authentication failed for user "secret_user"' });
  assert.equal(auth.code, '28P01');
  assert.equal(auth.hint.includes('secret_user'), false);

  const perm = classifyPgError({ code: '42501', message: 'permission denied for schema public' });
  assert.equal(perm.code, '42501');

  const hba = classifyPgError({ code: '28000', message: 'no pg_hba.conf entry for host' });
  assert.equal(hba.code, '28000');

  const ssl = classifyPgError({ message: 'The server does not support SSL connections' });
  assert.equal(ssl.code, 'SSL_ERROR');
});

test('sanitizeProductionPolicy validates enums, clamps numbers, and filters arrays', () => {
  assert.equal(sanitizeProductionPolicy(null), undefined);
  assert.equal(sanitizeProductionPolicy([]), undefined);

  const policy = sanitizeProductionPolicy({
    killSwitchEnabled: true,
    killSwitchRetryAfterSec: 1,
    rateLimitKeyStrategy: 'invalid_key',
    redisFailMode: 'fail_closed',
    maxBodyBytes: 999_999_999,
    maxJsonDepth: 999,
    ipAllowlistCidrs: ['10.0.0.0/8', '   ', 42],
    oasValidationMode: 'enforce',
    hmacSnapEnabled: true,
    mobileAttestationMode: 'shadow',
    androidPackageNames: ['id.arahint.app'],
    androidRequireStrongIntegrity: true,
    iosTeamId: 'AB12CD34EF',
  });
  assert.ok(policy);
  assert.equal(policy.killSwitchEnabled, true);
  assert.equal(policy.killSwitchRetryAfterSec, 5);
  assert.equal(policy.rateLimitKeyStrategy, 'jwt_sub_tenant');
  assert.equal(policy.redisFailMode, 'fail_closed');
  assert.equal(policy.maxBodyBytes, 52_428_800);
  assert.equal(policy.maxJsonDepth, 64);
  assert.deepEqual(policy.ipAllowlistCidrs, ['10.0.0.0/8']);
  assert.equal(policy.oasValidationMode, 'enforce');
  assert.equal(policy.hmacSnapEnabled, true);
  assert.equal(policy.piiScrubbingEnabled, true);
  assert.equal(policy.mobileAttestationMode, 'shadow');
  assert.deepEqual(policy.androidPackageNames, ['id.arahint.app']);
  assert.equal(policy.iosTeamId, 'AB12CD34EF');
});

test('sanitizeServicePatch persists policyFlows, cors, routes, uiConfig allowlist, and productionPolicy', () => {
  const patch = sanitizeServicePatch({
    policyFlows: [{ id: 'flow_1', name: 'Default Flow', enabled: true }],
    cors: { enabled: true, allowOrigins: ['https://api-management.arahint.id'] },
    routes: [{ id: 'r1', method: 'GET', upstreamPath: '/health' }],
    uiConfig: {
      plans: [{ id: 'p1', name: 'API Key Plan' }],
      visibility: 'PUBLIC',
      __proto_forbidden__: 'should-be-dropped',
      randomExtra: 123,
    },
    productionPolicy: {
      idempotencyRequired: true,
      oasValidationMode: 'enforce',
    },
  });
  assert.equal(Array.isArray(patch.policyFlows), true);
  assert.equal(patch.policyFlows?.length, 1);
  assert.deepEqual(patch.cors, { enabled: true, allowOrigins: ['https://api-management.arahint.id'] });
  assert.equal(patch.routes?.length, 1);
  assert.deepEqual(patch.uiConfig, {
    plans: [{ id: 'p1', name: 'API Key Plan' }],
    visibility: 'PUBLIC',
  });
  assert.equal(patch.productionPolicy?.idempotencyRequired, true);
  assert.equal(patch.productionPolicy?.oasValidationMode, 'enforce');
});


