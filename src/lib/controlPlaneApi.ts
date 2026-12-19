import { User } from 'firebase/auth';
import { createDefaultGraviteeApiFields } from '../data/seedData';
import {
  AuditEventRecord,
  AuthProviderType,
  BroadcastMessage,
  GatewayService,
  OAuthClientRecord,
  Tenant,
  UserRole,
} from '../types/gateway';

export type StorageMode = 'postgres' | 'firestore';

export interface SystemModeInfo {
  mode: StorageMode;
  postgresConfigured: boolean;
  postgresConnected: boolean;
  postgresErrorCode?: string;
  postgresHint?: string;
  redisConnected: boolean;
  environment: string;
  gatewayPublicUrl: string;
}

export interface ControlPlaneWorkspacePayload {
  role: UserRole;
  provider: AuthProviderType;
  canMutate: boolean;
  tenants: Tenant[];
  services: GatewayService[];
  oauthClients: OAuthClientRecord[];
  auditEvents: AuditEventRecord[];
  broadcastMessages: BroadcastMessage[];
}

interface RawServerService {
  id: string;
  tenantId: string;
  ownerUid: string;
  name: string;
  slug: string;
  version: string;
  description: string;
  contextPath?: string;
  upstreamBaseUrl: string;
  status: GatewayService['status'];
  loadBalancerAlgo: GatewayService['loadBalancerAlgo'];
  rateLimitRpm: number;
  rateLimitBurst: number;
  converterMode: GatewayService['converterMode'];
  meshMtlsEnabled: boolean;
  oauthRequired: boolean;
  pqcCipherSuite: string;
  policyFlows?: GatewayService['policyFlows'];
  cors?: GatewayService['cors'];
  productionPolicy?: GatewayService['productionPolicy'];
  uiConfig?: Partial<
    Pick<
      GatewayService,
      | 'plans'
      | 'virtualHostMode'
      | 'virtualHosts'
      | 'entrypoints'
      | 'subscriptionEntrypoints'
      | 'deadLetter'
      | 'responseTemplates'
      | 'members'
      | 'pathMappings'
      | 'alerts'
      | 'flowExecutionMode'
      | 'apiResources'
      | 'apiProperties'
      | 'visibility'
      | 'lifecycleState'
      | 'shardingTags'
      | 'policyFlow'
      | 'canaryWeightPercent'
    >
  >;
  upstreamNodes?: GatewayService['upstreamNodes'];
  routes?: GatewayService['routes'];
  createdAtIso: string;
}

export function hydrateServerService(raw: RawServerService, tenants: Tenant[]): GatewayService {
  const tenant = tenants.find((t) => t.id === raw.tenantId);
  const tenantSlug = tenant?.slug || 'tenant';
  const routes = Array.isArray(raw.routes) ? raw.routes : [];
  const defaults = createDefaultGraviteeApiFields(
    tenantSlug,
    raw.slug,
    Number(raw.rateLimitRpm || 300),
    Boolean(raw.oauthRequired),
    routes.map((r) => r.upstreamPath)
  );

  const policyFlows =
    Array.isArray(raw.policyFlows) && raw.policyFlows.length > 0
      ? raw.policyFlows
      : defaults.policyFlows;

  const upstreamNodes =
    Array.isArray(raw.upstreamNodes) && raw.upstreamNodes.length > 0
      ? raw.upstreamNodes
      : [
          {
            id: `${raw.id}_node_1`,
            host: String(raw.upstreamBaseUrl || 'localhost')
              .replace(/^https?:\/\//, '')
              .split('/')[0],
            port: raw.upstreamBaseUrl?.startsWith('https://') ? 443 : 80,
            weight: 1,
            activeConnections: 0,
            healthy: true,
            region: 'primary',
            spiffeId: `spiffe://aegisgate.mesh/ns/${tenantSlug}/sa/${raw.slug}`,
          },
        ];

  const ui = raw.uiConfig && typeof raw.uiConfig === 'object' ? raw.uiConfig : {};

  return {
    ...defaults,
    ...(ui.virtualHostMode !== undefined ? { virtualHostMode: Boolean(ui.virtualHostMode) } : {}),
    ...(Array.isArray(ui.virtualHosts) ? { virtualHosts: ui.virtualHosts } : {}),
    ...(Array.isArray(ui.entrypoints) ? { entrypoints: ui.entrypoints } : {}),
    ...(Array.isArray(ui.subscriptionEntrypoints)
      ? { subscriptionEntrypoints: ui.subscriptionEntrypoints }
      : {}),
    ...(ui.deadLetter && typeof ui.deadLetter === 'object' ? { deadLetter: ui.deadLetter } : {}),
    ...(Array.isArray(ui.responseTemplates) ? { responseTemplates: ui.responseTemplates } : {}),
    ...(Array.isArray(ui.plans) && ui.plans.length > 0 ? { plans: ui.plans } : {}),
    ...(Array.isArray(ui.members) ? { members: ui.members } : {}),
    ...(Array.isArray(ui.pathMappings) ? { pathMappings: ui.pathMappings } : {}),
    ...(Array.isArray(ui.alerts) ? { alerts: ui.alerts } : {}),
    ...(ui.flowExecutionMode ? { flowExecutionMode: ui.flowExecutionMode } : {}),
    ...(Array.isArray(ui.apiResources) ? { apiResources: ui.apiResources } : {}),
    ...(Array.isArray(ui.apiProperties) ? { apiProperties: ui.apiProperties } : {}),
    ...(ui.visibility === 'PUBLIC' || ui.visibility === 'PRIVATE'
      ? { visibility: ui.visibility }
      : {}),
    ...(ui.lifecycleState === 'PUBLISHED' ||
    ui.lifecycleState === 'UNPUBLISHED' ||
    ui.lifecycleState === 'DEPRECATED'
      ? { lifecycleState: ui.lifecycleState }
      : {}),
    ...(Array.isArray(ui.shardingTags) ? { shardingTags: ui.shardingTags } : {}),
    ...(Array.isArray(ui.policyFlow) && ui.policyFlow.length > 0
      ? { policyFlow: ui.policyFlow }
      : {}),
    ...(raw.cors && typeof raw.cors === 'object' ? { cors: { ...defaults.cors, ...raw.cors } } : {}),
    ...(raw.productionPolicy && typeof raw.productionPolicy === 'object'
      ? { productionPolicy: raw.productionPolicy }
      : {}),
    id: raw.id,
    tenantId: raw.tenantId,
    ownerUid: raw.ownerUid || 'postgres',
    name: raw.name,
    slug: raw.slug,
    version: raw.version || '1.0.0',
    description: raw.description || '',
    contextPath: raw.contextPath || defaults.contextPath,
    upstreamBaseUrl: raw.upstreamBaseUrl,
    status: raw.status || 'active',
    loadBalancerAlgo: raw.loadBalancerAlgo || 'round_robin',
    rateLimitRpm: Number(raw.rateLimitRpm || 300),
    rateLimitBurst: Number(raw.rateLimitBurst || 60),
    converterMode: raw.converterMode || 'passthrough',
    meshMtlsEnabled: Boolean(raw.meshMtlsEnabled),
    oauthRequired: Boolean(raw.oauthRequired),
    pqcCipherSuite: raw.pqcCipherSuite || 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65',
    canaryWeightPercent:
      typeof ui.canaryWeightPercent === 'number' && Number.isFinite(ui.canaryWeightPercent)
        ? ui.canaryWeightPercent
        : 0,
    policyFlows,
    upstreamNodes,
    routes,
    createdAtIso: raw.createdAtIso || new Date().toISOString(),
  };
}

export async function getSystemMode(): Promise<SystemModeInfo> {
  try {
    const res = await fetch('/api/system/mode', {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const contentType = res.headers.get('content-type') || '';
    if (!contentType.includes('application/json')) {
      throw new Error('Non-JSON response');
    }
    const data = (await res.json()) as Partial<SystemModeInfo>;
    return {
      mode: data.mode === 'postgres' ? 'postgres' : 'firestore',
      postgresConfigured: Boolean(data.postgresConfigured),
      postgresConnected: Boolean(data.postgresConnected),
      postgresErrorCode:
        typeof data.postgresErrorCode === 'string' && data.postgresErrorCode
          ? data.postgresErrorCode
          : undefined,
      postgresHint:
        typeof data.postgresHint === 'string' && data.postgresHint ? data.postgresHint : undefined,
      redisConnected: Boolean(data.redisConnected),
      environment: typeof data.environment === 'string' && data.environment ? data.environment : 'prod',
      gatewayPublicUrl:
        typeof data.gatewayPublicUrl === 'string' && /^https?:\/\//i.test(data.gatewayPublicUrl)
          ? data.gatewayPublicUrl.replace(/\/+$/, '')
          : 'https://api-gateway.arahint.id',
    };
  } catch {
    return {
      mode: 'firestore',
      postgresConfigured: false,
      postgresConnected: false,
      redisConnected: false,
      environment: 'prod',
      gatewayPublicUrl: 'https://api-gateway.arahint.id',
    };
  }
}

async function apiRequest<T>(user: User, path: string, init: RequestInit = {}): Promise<T> {
  const token = await user.getIdToken();
  const headers = new Headers(init.headers);
  headers.set('Authorization', `Bearer ${token}`);
  headers.set('Accept', 'application/json');
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(path, {
    ...init,
    headers,
  });

  const isJson = (res.headers.get('content-type') || '').includes('application/json');
  const payload = isJson ? ((await res.json()) as unknown) : null;

  if (!res.ok) {
    const serverMsg =
      payload && typeof payload === 'object' && 'error' in payload && typeof payload.error === 'string'
        ? payload.error
        : `Request failed (HTTP ${res.status})`;
    throw new Error(serverMsg);
  }

  return payload as T;
}

export async function fetchPostgresWorkspace(user: User): Promise<ControlPlaneWorkspacePayload> {
  const data = await apiRequest<{
    role: UserRole;
    provider: AuthProviderType;
    canMutate: boolean;
    tenants: Tenant[];
    services: RawServerService[];
    oauthClients: OAuthClientRecord[];
    auditEvents: AuditEventRecord[];
    broadcastMessages: BroadcastMessage[];
  }>(user, '/api/workspace', { method: 'GET' });

  const tenants = Array.isArray(data.tenants) ? data.tenants : [];
  const rawServices = Array.isArray(data.services) ? data.services : [];

  return {
    role: data.role === 'admin' ? 'admin' : 'readonly',
    provider: data.provider === 'google' ? 'google' : 'password',
    canMutate: Boolean(data.canMutate && data.role === 'admin'),
    tenants,
    services: rawServices.map((s) => hydrateServerService(s, tenants)),
    oauthClients: Array.isArray(data.oauthClients) ? data.oauthClients : [],
    auditEvents: Array.isArray(data.auditEvents) ? data.auditEvents : [],
    broadcastMessages: Array.isArray(data.broadcastMessages) ? data.broadcastMessages : [],
  };
}

export async function pgCreateTenant(
  user: User,
  draft: Omit<Tenant, 'id' | 'ownerUid' | 'createdAtIso'>
): Promise<Tenant> {
  return apiRequest<Tenant>(user, '/api/tenants', {
    method: 'POST',
    body: JSON.stringify(draft),
  });
}

export async function pgUpdateTenant(
  user: User,
  tenantId: string,
  patch: Partial<Pick<Tenant, 'pqcProfile' | 'status'>>
): Promise<Tenant> {
  return apiRequest<Tenant>(user, `/api/tenants/${encodeURIComponent(tenantId)}`, {
    method: 'PATCH',
    body: JSON.stringify(patch),
  });
}

export async function pgDeleteTenant(user: User, tenantId: string): Promise<void> {
  await apiRequest<{ ok: boolean }>(user, `/api/tenants/${encodeURIComponent(tenantId)}`, {
    method: 'DELETE',
  });
}

export async function pgUpsertService(
  user: User,
  service: GatewayService,
  environment: string,
  tenants: Tenant[]
): Promise<GatewayService> {
  const saved = await apiRequest<RawServerService>(user, '/api/services', {
    method: 'POST',
    body: JSON.stringify({
      tenantId: service.tenantId,
      name: service.name,
      slug: service.slug,
      version: service.version,
      description: service.description,
      environment,
      contextPath: service.contextPath,
      upstreamBaseUrl: service.upstreamBaseUrl,
      status: service.status,
      loadBalancerAlgo: service.loadBalancerAlgo,
      rateLimitRpm: service.rateLimitRpm,
      rateLimitBurst: service.rateLimitBurst,
      converterMode: service.converterMode,
      oauthRequired: service.oauthRequired,
      meshMtlsEnabled: service.meshMtlsEnabled,
      pqcCipherSuite: service.pqcCipherSuite,
      policyFlows: service.policyFlows,
      routes: service.routes.slice(0, 40),
    }),
  });
  return hydrateServerService(saved, tenants);
}

export type ServicePatchPayload = Partial<
  Pick<
    GatewayService,
    | 'name'
    | 'version'
    | 'description'
    | 'contextPath'
    | 'status'
    | 'upstreamBaseUrl'
    | 'loadBalancerAlgo'
    | 'rateLimitRpm'
    | 'rateLimitBurst'
    | 'converterMode'
    | 'meshMtlsEnabled'
    | 'oauthRequired'
    | 'pqcCipherSuite'
    | 'policyFlows'
    | 'cors'
    | 'routes'
    | 'productionPolicy'
  >
> & {
  uiConfig?: RawServerService['uiConfig'];
};

export async function pgUpdateService(
  user: User,
  serviceId: string,
  patch: ServicePatchPayload,
  tenants: Tenant[]
): Promise<GatewayService> {
  const updated = await apiRequest<RawServerService>(
    user,
    `/api/services/${encodeURIComponent(serviceId)}`,
    {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }
  );
  return hydrateServerService(updated, tenants);
}

export async function pgDeleteService(user: User, serviceId: string): Promise<void> {
  await apiRequest<{ ok: boolean }>(user, `/api/services/${encodeURIComponent(serviceId)}`, {
    method: 'DELETE',
  });
}

export async function pgCreateOAuthClient(
  user: User,
  client: OAuthClientRecord
): Promise<OAuthClientRecord> {
  return apiRequest<OAuthClientRecord>(user, '/api/oauth-clients', {
    method: 'POST',
    body: JSON.stringify({
      tenantId: client.tenantId,
      name: client.name,
      clientIdPublic: client.clientIdPublic,
      secretPrefix: client.secretPrefix,
      grantTypes: client.grantTypes,
      scopes: client.scopes,
    }),
  });
}

export async function pgRevokeOAuthClient(user: User, clientId: string): Promise<void> {
  await apiRequest<{ ok: boolean }>(
    user,
    `/api/oauth-clients/${encodeURIComponent(clientId)}/revoke`,
    {
      method: 'PATCH',
    }
  );
}

export async function pgCreateBroadcastMessage(
  user: User,
  draft: Omit<BroadcastMessage, 'id' | 'sentAt'>
): Promise<BroadcastMessage> {
  return apiRequest<BroadcastMessage>(user, '/api/broadcast-messages', {
    method: 'POST',
    body: JSON.stringify(draft),
  });
}

export async function pgAppendAuditEvent(
  user: User,
  event: AuditEventRecord,
  tenantId?: string | null
): Promise<void> {
  await apiRequest<{ ok: boolean }>(user, '/api/audit-events', {
    method: 'POST',
    body: JSON.stringify({
      tenantId: tenantId || null,
      apiId: event.apiId || null,
      event: event.event,
      category: event.category,
      detail: event.detail,
    }),
  });
}

export function extractControlPlaneError(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message.trim()) {
    return `${fallback}: ${err.message.trim().slice(0, 220)}`;
  }
  return fallback;
}
