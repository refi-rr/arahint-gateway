import test from 'node:test';
import assert from 'node:assert/strict';
import { diagnoseLiveGatewayResponse } from './liveGatewayDiagnostics';

test('detects nginx 502 Bad Gateway HTML as non-gateway proxy error', () => {
  const html =
    '<html><head><title>502 Bad Gateway</title></head><body><center><h1>502 Bad Gateway</h1></center><hr><center>nginx/1.31.10</center></body></html>';
  const result = diagnoseLiveGatewayResponse(
    502,
    { 'content-type': 'text/html' },
    html
  );

  assert.equal(result.isFromGateway, false);
  assert.equal(result.serverBanner, 'nginx/1.31.10');
  assert.equal(result.isProxyBadGateway, true);
  assert.equal(result.rateLimitObserved, false);
  assert.equal(result.rateLimitRemaining, null);
  assert.match(result.nodeLabel, /nginx\/1\.31\.10/i);
  assert.doesNotMatch(result.pqcLabel, /MLKEM/i);
  assert.match(result.diagnosticMessage || '', /aegisgate-gateway/i);
});

test('trusts genuine X-Aegis-* headers from Rust Pingora gateway', () => {
  const result = diagnoseLiveGatewayResponse(
    200,
    {
      'content-type': 'application/json',
      'x-aegis-upstream': 'arahint-be:4000',
      'x-aegis-crypto': 'TLSv1.3 / X25519MLKEM768',
      'x-aegis-policies': 'rate-limit,cors',
      'x-ratelimit-remaining': '4992',
    },
    '{"ok":true}'
  );

  assert.equal(result.isFromGateway, true);
  assert.equal(result.isProxyBadGateway, false);
  assert.equal(result.nodeLabel, 'arahint-be:4000');
  assert.equal(result.pqcLabel, 'TLSv1.3 / X25519MLKEM768');
  assert.equal(result.meshLabel, 'policies: rate-limit,cors');
  assert.equal(result.rateLimitObserved, true);
  assert.equal(result.rateLimitRemaining, 4992);
  assert.equal(result.diagnosticMessage, null);
});

test('handles upstream 502 actually emitted by Rust Pingora without misattributing to proxy', () => {
  const result = diagnoseLiveGatewayResponse(
    502,
    {
      'content-type': 'application/problem+json',
      'x-aegis-request-id': 'req-123',
      'x-aegis-upstream': 'arahint-be:4000',
    },
    '{"title":"Bad Gateway"}'
  );

  assert.equal(result.isFromGateway, true);
  assert.equal(result.isProxyBadGateway, false);
  assert.equal(result.nodeLabel, 'arahint-be:4000');
  assert.equal(result.diagnosticMessage, null);
});
