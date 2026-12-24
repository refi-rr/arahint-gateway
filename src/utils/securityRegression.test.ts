import test from 'node:test';
import assert from 'node:assert/strict';

import {
  deriveUpstreamPoolEntry,
  isBlockedUpstreamHost,
  normalizeSlug,
  sanitizeProductionPolicy,
} from './controlPlanePayload';
import { convertPayload, executePolicyTransformation } from './gatewayEngine';
import { buildSafeGatewayTargetUrl, parsePrometheusMetrics } from './realRuntimeHelpers';

test('SSRF guard blocks FQDN trailing dot, IPv4-mapped/6to4/NAT64, multicast and metadata hostnames', () => {
  // FQDN form with trailing dot resolves identically to the bare host.
  assert.equal(deriveUpstreamPoolEntry('http://localhost.:8080'), null);
  assert.equal(deriveUpstreamPoolEntry('http://foo.localhost.:8080'), null);
  // URL() normalizes [::ffff:127.0.0.1] to [::ffff:7f00:1]; both raw and normalized forms must block.
  assert.equal(isBlockedUpstreamHost('::ffff:127.0.0.1'), true);
  assert.equal(isBlockedUpstreamHost('[::ffff:7f00:1]'), true);
  assert.equal(isBlockedUpstreamHost('[::ffff:a9fe:a9fe]'), true); // 169.254.169.254
  assert.equal(isBlockedUpstreamHost('[::ffff:a00:1]'), true); // 10.0.0.1
  assert.equal(deriveUpstreamPoolEntry('http://[::ffff:127.0.0.1]:8080'), null);
  assert.equal(deriveUpstreamPoolEntry('http://[::ffff:169.254.169.254]/latest/meta-data'), null);
  assert.equal(deriveUpstreamPoolEntry('http://[ff02::1]:8080'), null); // IPv6 multicast
  assert.equal(deriveUpstreamPoolEntry('http://[2002:7f00:1::1]:8080'), null); // 6to4 loopback
  assert.equal(deriveUpstreamPoolEntry('http://[64:ff9b::7f00:1]:8080'), null); // NAT64 loopback
  assert.equal(deriveUpstreamPoolEntry('http://metadata.google.internal'), null);
});

test('SSRF guard still allows public hosts', () => {
  assert.equal(isBlockedUpstreamHost('api.example.com'), false);
  assert.equal(isBlockedUpstreamHost('93.184.216.34'), false);
  assert.equal(isBlockedUpstreamHost('[2606:4700:4700::1111]'), false);
  assert.equal(isBlockedUpstreamHost('[2002:5db8:d822::1]'), false); // 6to4 of 93.184.216.34
  assert.equal(deriveUpstreamPoolEntry('https://api.example.com/v1'), 'api.example.com:443');
});

test('normalizeSlug does not fall back to default when a 64-char cut ends on a hyphen', () => {
  assert.equal(normalizeSlug(`${'a'.repeat(63)}-bbb`), 'a'.repeat(63));
  assert.equal(normalizeSlug('a'.repeat(64)), 'a'.repeat(64));
  assert.equal(normalizeSlug('a'.repeat(64) + 'z'), 'a'.repeat(64));
});

test('sanitizeProductionPolicy treats null/blank/boolean numbers as missing and rejects string booleans', () => {
  const policy = sanitizeProductionPolicy({
    killSwitchRetryAfterSec: null,
    maxBodyBytes: '',
    cbFailureThreshold: null,
    killSwitchEnabled: 'false',
    hmacSnapEnabled: 'true',
    idempotencyRequired: 'yes',
  });
  assert.ok(policy);
  assert.equal(policy.killSwitchRetryAfterSec, 120);
  assert.equal(policy.maxBodyBytes, 2_097_152);
  assert.equal(policy.cbFailureThreshold, 5);
  assert.equal(policy.killSwitchEnabled, false);
  assert.equal(policy.hmacSnapEnabled, true);
  assert.equal(policy.idempotencyRequired, false);
});

test('JOLT transformation cannot pollute Object.prototype', () => {
  const out = executePolicyTransformation(
    'json-to-json',
    JSON.stringify({ a: 1 }),
    {
      joltSpec: JSON.stringify([
        { operation: 'shift', spec: { a: '__proto__.isAdmin' } },
        { operation: 'shift', spec: { a: 'constructor.prototype.isAdmin' } },
      ]),
    }
  );
  assert.equal(({} as Record<string, unknown>).isAdmin, undefined);
  assert.equal(Object.prototype.hasOwnProperty('isAdmin'), false);
  assert.equal(out.ok, true);
  assert.equal(out.output.includes('isAdmin'), false);
});

test('XML to JSON ignores prototype-polluting element names and keeps remaining data', () => {
  const out = convertPayload(
    '<Root><__proto__><polluted>yes</polluted></__proto__><ok>1</ok></Root>',
    'xml_to_json'
  );
  assert.equal(out.ok, true);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
  assert.deepEqual(JSON.parse(out.output), { Root: { ok: 1 } });
});

test('parsePrometheusMetrics handles escaped label values', () => {
  const text = [
    'aegis_requests_total{tenant="a\\"b",route_template="/x\\ty",status="200"} 3',
    'aegis_rate_limited_total 1',
  ].join('\n');
  const parsed = parsePrometheusMetrics(text);
  assert.equal(parsed.requests.length, 1);
  assert.equal(parsed.requests[0].tenant, 'a"b');
  assert.equal(parsed.requests[0].routeTemplate, '/x\ty');
  assert.equal(parsed.totalRequests, 3);
  assert.equal(parsed.rateLimitedTotal, 1);
});

test('buildSafeGatewayTargetUrl rejects contextPath traversal/backslashes and preserves the full query', () => {
  assert.throws(() => buildSafeGatewayTargetUrl('https://gw.example', '../..', '/x'));
  assert.throws(() => buildSafeGatewayTargetUrl('https://gw.example', '/t/a/../b', '/x'));
  assert.throws(() => buildSafeGatewayTargetUrl('https://gw.example', '/t/a/svc', '/\\evil.com'));

  const url = buildSafeGatewayTargetUrl('https://gw.example', '/t/a/svc', '/a?x=1?y=2#frag');
  assert.ok(url.startsWith('https://gw.example/t/a/svc/a?x=1?y=2'));
});

test('tenant and service rate limits treat null/blank/boolean as missing instead of clamping to minimum', async () => {
  const { validateTenantInput, sanitizeServicePatch } = await import('./controlPlanePayload');
  const tenant = validateTenantInput({ name: 'Acme', rateLimitRpm: null });
  assert.equal(tenant.ok, true);
  if (tenant.ok) assert.equal(tenant.data.rateLimitRpm, 600);

  const tenantBlank = validateTenantInput({ name: 'Acme', rateLimitRpm: '' });
  assert.equal(tenantBlank.ok, true);
  if (tenantBlank.ok) assert.equal(tenantBlank.data.rateLimitRpm, 600);

  const tenantLow = validateTenantInput({ name: 'Acme', rateLimitRpm: 1 });
  assert.equal(tenantLow.ok, true);
  if (tenantLow.ok) assert.equal(tenantLow.data.rateLimitRpm, 10);

  assert.equal(sanitizeServicePatch({ rateLimitRpm: null }).rateLimitRpm, undefined);
  assert.equal(sanitizeServicePatch({ rateLimitBurst: '' }).rateLimitBurst, undefined);
  assert.equal(sanitizeServicePatch({ rateLimitRpm: false }).rateLimitRpm, undefined);
  assert.equal(sanitizeServicePatch({ rateLimitRpm: 0 }).rateLimitRpm, 1);
  assert.equal(sanitizeServicePatch({ rateLimitRpm: 2_000_000 }).rateLimitRpm, 1_000_000);
});
