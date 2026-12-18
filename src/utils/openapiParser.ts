import { HttpMethod, MappedRoute, RouteParam } from '../types/gateway';

export interface ParsedOpenApiResult {
  name: string;
  slug: string;
  version: string;
  description: string;
  upstreamBaseUrl: string;
  oauthDetected: boolean;
  routes: MappedRoute[];
}

export type ParseOutcome =
  | { ok: true; data: ParsedOpenApiResult }
  | { ok: false; error: string };

const SUPPORTED_METHODS: HttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

export function toSafeSlug(input: string, fallback = 'api-service'): string {
  const normalized = input
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return normalized.length > 0 ? normalized : fallback;
}

export function isValidUpstreamUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function buildSchemaExample(schema: Record<string, unknown> | undefined): unknown {
  if (!schema || typeof schema !== 'object') {
    return { status: 'ok' };
  }
  if (schema.example !== undefined) {
    return schema.example;
  }
  if (schema.type === 'object' && schema.properties && typeof schema.properties === 'object') {
    const out: Record<string, unknown> = {};
    const props = schema.properties as Record<string, Record<string, unknown>>;
    for (const [key, propDef] of Object.entries(props)) {
      if (propDef.example !== undefined) {
        out[key] = propDef.example;
      } else if (propDef.type === 'number' || propDef.type === 'integer') {
        out[key] = 100;
      } else if (propDef.type === 'boolean') {
        out[key] = true;
      } else if (propDef.type === 'array') {
        out[key] = [];
      } else {
        out[key] = `sample_${key}`;
      }
    }
    return out;
  }
  if (schema.type === 'array') {
    return [buildSchemaExample(schema.items as Record<string, unknown> | undefined)];
  }
  return { message: 'processed' };
}

export function parseOpenApiJson(rawJson: string, tenantSlug: string): ParseOutcome {
  if (!rawJson || !rawJson.trim()) {
    return { ok: false, error: 'OpenAPI JSON payload is empty. Upload a .json file or paste a valid specification.' };
  }

  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(rawJson) as Record<string, unknown>;
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid JSON syntax';
    return { ok: false, error: `Failed to parse JSON: ${msg}` };
  }

  if (!doc || typeof doc !== 'object') {
    return { ok: false, error: 'OpenAPI specification must be a JSON object.' };
  }

  const hasOpenApiVersion = typeof doc.openapi === 'string' || typeof doc.swagger === 'string';
  if (!hasOpenApiVersion) {
    return { ok: false, error: 'Missing "openapi" (3.x) or "swagger" (2.0) version field.' };
  }

  const info = (doc.info && typeof doc.info === 'object' ? doc.info : {}) as Record<string, unknown>;
  const name = typeof info.title === 'string' && info.title.trim() ? info.title.trim().slice(0, 120) : 'Untitled Backend Service';
  const version = typeof info.version === 'string' && info.version.trim() ? info.version.trim().slice(0, 32) : '1.0.0';
  const description = typeof info.description === 'string' ? info.description.trim().slice(0, 600) : `Auto-mapped service for ${name}`;
  const serviceSlug = toSafeSlug(name);
  const safeTenantSlug = toSafeSlug(tenantSlug, 'tenant');

  // Extract upstream server URL (OpenAPI 3.x servers[] or Swagger 2.0 host + basePath)
  let upstreamBaseUrl = 'https://api.internal.mesh';
  if (Array.isArray(doc.servers) && doc.servers.length > 0) {
    const firstServer = doc.servers[0] as Record<string, unknown>;
    if (typeof firstServer?.url === 'string' && isValidUpstreamUrl(firstServer.url)) {
      upstreamBaseUrl = firstServer.url.replace(/\/+$/, '').slice(0, 300);
    }
  } else if (typeof doc.host === 'string' && doc.host.trim()) {
    const schemes = Array.isArray(doc.schemes) ? doc.schemes : ['https'];
    const scheme = schemes.includes('https') ? 'https' : 'http';
    const basePath = typeof doc.basePath === 'string' ? doc.basePath : '';
    const candidate = `${scheme}://${doc.host.trim()}${basePath}`;
    if (isValidUpstreamUrl(candidate)) {
      upstreamBaseUrl = candidate.replace(/\/+$/, '').slice(0, 300);
    }
  }

  const components = (doc.components && typeof doc.components === 'object' ? doc.components : {}) as Record<string, unknown>;
  const securitySchemes = (components.securitySchemes || doc.securityDefinitions || {}) as Record<string, unknown>;
  const oauthDetected = Object.keys(securitySchemes).length > 0 || Array.isArray(doc.security);

  const pathsObj = doc.paths as Record<string, Record<string, unknown>> | undefined;
  if (!pathsObj || typeof pathsObj !== 'object' || Object.keys(pathsObj).length === 0) {
    return { ok: false, error: 'No "paths" entries found in OpenAPI document to auto-map.' };
  }

  const routes: MappedRoute[] = [];
  let routeIdx = 0;

  for (const [rawPath, pathItem] of Object.entries(pathsObj)) {
    if (!pathItem || typeof pathItem !== 'object') continue;
    const normalizedPath = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;

    for (const method of SUPPORTED_METHODS) {
      const op = pathItem[method.toLowerCase()] as Record<string, unknown> | undefined;
      if (!op || typeof op !== 'object') continue;
      if (routes.length >= 40) break;

      routeIdx += 1;
      const summary =
        typeof op.summary === 'string' && op.summary.trim()
          ? op.summary.trim().slice(0, 140)
          : `${method} ${normalizedPath}`;
      const tags = Array.isArray(op.tags) && typeof op.tags[0] === 'string' ? op.tags[0] : 'General';

      const rawParams = Array.isArray(op.parameters) ? (op.parameters as Record<string, unknown>[]) : [];
      const params: RouteParam[] = rawParams
        .filter((p) => p && typeof p.name === 'string')
        .slice(0, 10)
        .map((p) => {
          const loc = p.in === 'path' || p.in === 'query' || p.in === 'header' ? p.in : 'query';
          const schemaObj = (p.schema && typeof p.schema === 'object' ? p.schema : {}) as Record<string, unknown>;
          return {
            name: String(p.name).slice(0, 48),
            in: loc,
            required: Boolean(p.required || loc === 'path'),
            type: typeof schemaObj.type === 'string' ? schemaObj.type : 'string',
            description: typeof p.description === 'string' ? p.description.slice(0, 140) : '',
            example: p.example !== undefined ? String(p.example) : schemaObj.example !== undefined ? String(schemaObj.example) : undefined,
          };
        });

      let requestBodyExample: string | undefined;
      if (op.requestBody && typeof op.requestBody === 'object') {
        const rb = op.requestBody as Record<string, unknown>;
        const content = (rb.content && typeof rb.content === 'object' ? rb.content : {}) as Record<string, Record<string, unknown>>;
        const appJson = content['application/json'];
        if (appJson) {
          if (appJson.example !== undefined) {
            requestBodyExample = JSON.stringify(appJson.example, null, 2);
          } else if (appJson.schema && typeof appJson.schema === 'object') {
            requestBodyExample = JSON.stringify(buildSchemaExample(appJson.schema as Record<string, unknown>), null, 2);
          }
        }
      } else if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
        requestBodyExample = JSON.stringify({ requestId: `req_${routeIdx}`, timestamp: '2026-12-17T08:00:00Z' }, null, 2);
      }

      let responseExampleObj: unknown = {
        ok: true,
        service: serviceSlug,
        endpoint: normalizedPath,
        data: { id: `res_${routeIdx}`, verified: true },
      };

      if (op.responses && typeof op.responses === 'object') {
        const resps = op.responses as Record<string, Record<string, unknown>>;
        const okResp = resps['200'] || resps['201'] || Object.values(resps)[0];
        if (okResp && okResp.content && typeof okResp.content === 'object') {
          const content = okResp.content as Record<string, Record<string, unknown>>;
          const appJson = content['application/json'];
          if (appJson?.example !== undefined) {
            responseExampleObj = appJson.example;
          } else if (appJson?.schema && typeof appJson.schema === 'object') {
            responseExampleObj = buildSchemaExample(appJson.schema as Record<string, unknown>);
          }
        }
      }

      const opSecurity = Array.isArray(op.security) ? op.security : Array.isArray(doc.security) ? doc.security : [];
      const scopes: string[] = [];
      for (const secItem of opSecurity) {
        if (secItem && typeof secItem === 'object') {
          for (const vals of Object.values(secItem as Record<string, unknown>)) {
            if (Array.isArray(vals)) {
              for (const s of vals) {
                if (typeof s === 'string' && !scopes.includes(s)) scopes.push(s);
              }
            }
          }
        }
      }

      routes.push({
        id: `rt_${serviceSlug}_${routeIdx}`,
        method,
        upstreamPath: normalizedPath,
        gatewayPath: `/t/${safeTenantSlug}/${serviceSlug}${normalizedPath}`,
        summary,
        tag: tags,
        requiresAuth: oauthDetected || scopes.length > 0,
        scopes: scopes.length > 0 ? scopes : oauthDetected ? ['api:read'] : [],
        params,
        requestBodyExample,
        responseExample: JSON.stringify(responseExampleObj, null, 2),
      });
    }
  }

  if (routes.length === 0) {
    return { ok: false, error: 'No supported HTTP methods (GET, POST, PUT, PATCH, DELETE) found under "paths".' };
  }

  return {
    ok: true,
    data: {
      name,
      slug: serviceSlug,
      version,
      description,
      upstreamBaseUrl,
      oauthDetected,
      routes,
    },
  };
}
