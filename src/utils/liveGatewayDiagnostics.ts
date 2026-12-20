export interface LiveGatewayDiagnosis {
  isFromGateway: boolean;
  serverBanner: string | null;
  nodeLabel: string;
  pqcLabel: string;
  meshLabel: string;
  rateLimitObserved: boolean;
  rateLimitRemaining: number | null;
  isProxyBadGateway: boolean;
  diagnosticMessage: string | null;
}

function getHeaderCaseInsensitive(
  headers: Record<string, string>,
  targetName: string
): string | null {
  const lower = targetName.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower && typeof v === 'string' && v.trim() !== '') {
      return v.trim();
    }
  }
  return null;
}

function extractHtmlServerBanner(body: string): string | null {
  if (!body || !/<html|<center/i.test(body)) return null;
  const match = body.match(/<center>\s*([^<]+?)\s*<\/center>\s*<\/body>/i);
  if (match && match[1]) {
    return match[1].trim();
  }
  const nginxMatch = body.match(/\b(nginx\/[\d.]+)\b/i);
  if (nginxMatch && nginxMatch[1]) {
    return nginxMatch[1].trim();
  }
  return null;
}

/**
 * Diagnoses whether an HTTP response actually passed through Rust Pingora
 * (presence of X-Aegis-* response headers) or failed earlier at a reverse proxy
 * such as Nginx returning 502 Bad Gateway.
 */
export function diagnoseLiveGatewayResponse(
  status: number,
  headers: Record<string, string>,
  body: string
): LiveGatewayDiagnosis {
  const xAegisKeys = Object.keys(headers).filter((k) =>
    k.toLowerCase().startsWith('x-aegis-')
  );
  const isFromGateway = xAegisKeys.length > 0;

  const upstreamHeader = getHeaderCaseInsensitive(headers, 'x-aegis-upstream');
  const cryptoHeader = getHeaderCaseInsensitive(headers, 'x-aegis-crypto');
  const policiesHeader = getHeaderCaseInsensitive(headers, 'x-aegis-policies');
  const serverHeader = getHeaderCaseInsensitive(headers, 'server');
  const rateLimitHeader = getHeaderCaseInsensitive(headers, 'x-ratelimit-remaining');

  const serverBanner = serverHeader || extractHtmlServerBanner(body);
  const parsedRateLimit =
    rateLimitHeader !== null && Number.isFinite(Number(rateLimitHeader))
      ? Number(rateLimitHeader)
      : null;

  const isNginxLike = Boolean(serverBanner && /nginx/i.test(serverBanner));
  const isProxyBadGateway =
    (status === 502 || status === 503 || status === 504) && !isFromGateway;

  let nodeLabel: string;
  if (upstreamHeader) {
    nodeLabel = upstreamHeader;
  } else if (isFromGateway) {
    nodeLabel = 'rust-pingora';
  } else if (serverBanner) {
    nodeLabel = `${serverBanner} (non-gateway)`;
  } else {
    nodeLabel = 'non-gateway (no X-Aegis-* header)';
  }

  const pqcLabel = cryptoHeader
    ? cryptoHeader
    : isFromGateway
      ? 'not reported by gateway'
      : 'n/a (not from Rust gateway)';

  const meshLabel = policiesHeader
    ? `policies: ${policiesHeader}`
    : isFromGateway
      ? 'live-gateway'
      : isNginxLike
        ? `stopped at ${serverBanner}`
        : 'not reached Rust Pingora';

  let diagnosticMessage: string | null = null;
  if (isProxyBadGateway) {
    if (isNginxLike) {
      diagnosticMessage = `HTTP ${status} berasal dari ${serverBanner}, bukan dari Rust Pingora (tidak ada header X-Aegis-*). Pastikan container aegisgate-gateway berjalan dan upstream Nginx mengarah ke port data plane (:8131).`;
    } else if (serverBanner) {
      diagnosticMessage = `HTTP ${status} berasal dari ${serverBanner} sebelum mencapai Rust Pingora (tidak ada header X-Aegis-*). Periksa container aegisgate-gateway dan konektivitas reverse proxy ke :8131.`;
    } else {
      diagnosticMessage = `HTTP ${status} diterima tanpa header X-Aegis-* — request kemungkinan gagal di reverse proxy/load balancer sebelum mencapai Rust Pingora (:8131).`;
    }
  }

  return {
    isFromGateway,
    serverBanner,
    nodeLabel,
    pqcLabel,
    meshLabel,
    rateLimitObserved: parsedRateLimit !== null,
    rateLimitRemaining: parsedRateLimit,
    isProxyBadGateway,
    diagnosticMessage,
  };
}
