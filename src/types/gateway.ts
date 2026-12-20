export type UserRole = 'admin' | 'readonly';

export type AuthProviderType = 'password' | 'google';

export type EnvironmentId = 'prod' | 'staging' | 'dev';

export type PlanTier = 'starter' | 'growth' | 'enterprise';

export type PqcProfile =
  | 'hybrid_x25519_mlkem768'
  | 'strict_mlkem1024'
  | 'classical_fallback';

export type LoadBalancerAlgo =
  | 'round_robin'
  | 'least_conn'
  | 'weighted'
  | 'ketama_hash';

export type ConverterMode =
  | 'passthrough'
  | 'json_to_xml'
  | 'xml_to_json'
  | 'grpc_transcode'
  | 'envelope_wrap';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export type PrimarySection =
  | 'dashboard'
  | 'apis'
  | 'applications'
  | 'gateways'
  | 'audit'
  | 'messages'
  | 'settings'
  | 'developer_portal';

export type ApiSubSection =
  | 'design'
  | 'portal_general'
  | 'portal_plans'
  | 'portal_docs'
  | 'portal_access'
  | 'proxy_general'
  | 'proxy_backend'
  | 'analytics_overview'
  | 'analytics_logs'
  | 'analytics_paths'
  | 'analytics_alerts'
  | 'audit_log'
  | 'audit_history'
  | 'audit_events'
  | 'notifications';

export type ActiveSection = PrimarySection;

export interface RouteParam {
  name: string;
  in: 'path' | 'query' | 'header';
  required: boolean;
  type: string;
  description: string;
  example?: string;
}

export interface MappedRoute {
  id: string;
  method: HttpMethod;
  upstreamPath: string;
  gatewayPath: string;
  summary: string;
  tag: string;
  requiresAuth: boolean;
  scopes: string[];
  params: RouteParam[];
  requestBodyExample?: string;
  responseExample: string;
}

export interface UpstreamNode {
  id: string;
  host: string;
  port: number;
  weight: number;
  activeConnections: number;
  healthy: boolean;
  region: string;
  spiffeId: string;
}

export interface EntrypointConfig {
  id: string;
  name: 'HTTP Proxy' | 'SSE' | 'HTTP post' | 'Websocket' | 'gRPC';
  mode: 'Sync' | 'Sub' | 'Pub' | 'Pub/Sub';
  installed: boolean;
  enabled: boolean;
  qos: 'AUTO' | 'AT_LEAST_ONCE' | 'AT_MOST_ONCE';
  heartbeatMs?: number;
}

export interface SubscriptionEntrypointConfig {
  id: string;
  type: 'Webhook' | 'Webhook advanced';
  installed: boolean;
  enabled: boolean;
  callbackHeader: string;
}

export interface DeadLetterConfig {
  enabled: boolean;
  targetEndpoint: string;
  maxRetries: number;
  backoffMs: number;
  preserveHeaders: boolean;
}

export interface CorsConfig {
  enabled: boolean;
  allowOrigin: string;
  allowMethods: HttpMethod[];
  allowHeaders: string;
  allowCredentials: boolean;
  maxAgeSeconds: number;
}

export interface ResponseTemplateConfig {
  id: string;
  key: string;
  statusCode: number;
  contentType: string;
  body: string;
}

export interface ApiPlan {
  id: string;
  name: string;
  securityType: 'KEY_LESS' | 'API_KEY' | 'OAUTH2' | 'JWT';
  status: 'PUBLISHED' | 'STAGING' | 'DEPRECATED';
  validation: 'AUTO' | 'MANUAL';
  rateLimitRpm: number;
  quotaPerDay: number;
  activeSubscriptions: number;
  description: string;
}

export interface ApiMember {
  id: string;
  name: string;
  email: string;
  role: 'PRIMARY_OWNER' | 'OWNER' | 'USER' | 'REVIEWER';
  type: 'USER' | 'GROUP';
}

export interface AlertRule {
  id: string;
  name: string;
  metric: 'LATENCY_P95_MS' | 'ERROR_RATE_5XX' | 'RATE_LIMIT_429' | 'UPSTREAM_DOWN';
  threshold: string;
  channel: 'Webhook' | 'Email' | 'Slack';
  enabled: boolean;
}

export type PolicyCategory =
  | 'Transformation'
  | 'Security'
  | 'Traffic Shaping'
  | 'Routing & Scripting';

export type PolicyPhase = 'REQUEST' | 'RESPONSE' | 'PUBLISH' | 'SUBSCRIBE';

export type FlowExecutionMode = 'DEFAULT' | 'BEST_MATCH';

export interface PolicyPluginDefinition {
  id: string;
  name: string;
  category: PolicyCategory;
  phases: PolicyPhase[];
  enterprise?: boolean;
  isFormatConverter?: boolean;
  version: string;
  shortDescription: string;
  defaultConfig: Record<string, string | number | boolean>;
  sampleInput?: string;
}

export interface FlowPolicyInstance {
  id: string;
  pluginId: string;
  name: string;
  category: PolicyCategory;
  phase: PolicyPhase;
  enabled: boolean;
  description: string;
  condition: string;
  config: Record<string, string | number | boolean>;
}

export interface PolicyStudioFlow {
  id: string;
  name: string;
  scope: 'COMMON' | 'PLAN';
  planId?: string;
  enabled: boolean;
  pathOperator: 'STARTS_WITH' | 'EQUALS';
  path: string;
  methods: HttpMethod[];
  operations: ('PUBLISH' | 'SUBSCRIBE')[];
  condition: string;
  policies: FlowPolicyInstance[];
}

export interface ApiResourceItem {
  id: string;
  name: string;
  type: 'oauth2-am-resource' | 'cache-redis' | 'confluent-schema-registry' | 'keycloak-adapter';
  enabled: boolean;
  endpoint: string;
}

export interface ApiPropertyItem {
  key: string;
  value: string;
  encrypted: boolean;
}

export interface PolicyFlowStep {
  id: string;
  phase: 'REQUEST' | 'RESPONSE';
  policy: 'Rate Limiter' | 'OAuth2 / JWT' | 'Message Converter' | 'IP Filter' | 'Header Transform' | 'JSON Threat Protection';
  enabled: boolean;
  summary: string;
}

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  ownerUid: string;
  plan: PlanTier;
  status: 'active' | 'suspended';
  pqcProfile: PqcProfile;
  rateLimitRpm: number;
  createdAtIso: string;
}

export interface GatewayService {
  id: string;
  tenantId: string;
  ownerUid: string;
  environment: EnvironmentId;
  name: string;
  slug: string;
  version: string;
  description: string;
  upstreamBaseUrl: string;
  contextPath: string;
  virtualHostMode: boolean;
  virtualHosts: { host: string; path: string; overrideEntrypoint: boolean }[];
  visibility: 'PUBLIC' | 'PRIVATE';
  lifecycleState: 'PUBLISHED' | 'UNPUBLISHED' | 'DEPRECATED';
  status: 'active' | 'paused' | 'deprecated';
  loadBalancerAlgo: LoadBalancerAlgo;
  rateLimitRpm: number;
  rateLimitBurst: number;
  converterMode: ConverterMode;
  meshMtlsEnabled: boolean;
  oauthRequired: boolean;
  pqcCipherSuite: string;
  canaryWeightPercent: number;
  shardingTags: string[];
  entrypoints: EntrypointConfig[];
  subscriptionEntrypoints: SubscriptionEntrypointConfig[];
  deadLetter: DeadLetterConfig;
  cors: CorsConfig;
  responseTemplates: ResponseTemplateConfig[];
  plans: ApiPlan[];
  members: ApiMember[];
  pathMappings: string[];
  alerts: AlertRule[];
  policyFlow: PolicyFlowStep[];
  flowExecutionMode: FlowExecutionMode;
  policyFlows: PolicyStudioFlow[];
  apiResources: ApiResourceItem[];
  apiProperties: ApiPropertyItem[];
  upstreamNodes: UpstreamNode[];
  routes: MappedRoute[];
  productionPolicy?: ProductionBaselinePolicy;
  revisions?: MakerCheckerRevision[];
  revokedTokens?: RevokedTokenEntry[];
  createdAtIso: string;
}

export type RateLimitKeyStrategy = 'jwt_sub_tenant' | 'api_key' | 'tenant_service' | 'client_ip';
export type RedisFailMode = 'fail_open' | 'fail_closed';
export type OasValidationMode = 'off' | 'shadow' | 'enforce';
export type MobileAttestationMode = 'off' | 'shadow' | 'enforce';

export interface ProductionBaselinePolicy {
  killSwitchEnabled: boolean;
  killSwitchRetryAfterSec: number;
  rateLimitKeyStrategy: RateLimitKeyStrategy;
  redisFailMode: RedisFailMode;
  maxBodyBytes: number;
  maxJsonDepth: number;
  ipAllowlistCidrs: string[];
  ipDenylistCidrs: string[];
  oasValidationMode: OasValidationMode;
  hmacSnapEnabled: boolean;
  hmacTimestampWindowSec: number;
  idempotencyRequired: boolean;
  piiScrubbingEnabled: boolean;
  responseCacheTtlSec: number;
  cbFailureThreshold: number;
  cbOpenSeconds: number;
  connectTimeoutMs: number;
  readTimeoutMs: number;
  writeTimeoutMs: number;
  safeRetryMaxAttempts: number;
  mobileAttestationMode: MobileAttestationMode;
  androidPackageNames: string[];
  androidCertSha256Digests: string[];
  androidRequireStrongIntegrity: boolean;
  iosTeamId: string;
  iosBundleIds: string[];
  attestationNonceTtlSec: number;
}

export interface MakerCheckerRevision {
  id: string;
  revisionNumber: number;
  checksum: string;
  diffSummary: string;
  createdBy: string;
  approvedBy?: string;
  status: 'PENDING_APPROVAL' | 'APPROVED' | 'REJECTED' | 'ROLLED_BACK';
  createdAt: string;
  snapshotPolicy: ProductionBaselinePolicy;
}

export interface RevokedTokenEntry {
  id: string;
  targetType: 'jti' | 'sub';
  identifier: string;
  reason: string;
  revokedBy: string;
  revokedAt: string;
}

export interface OAuthClientRecord {
  id: string;
  tenantId: string;
  ownerUid: string;
  name: string;
  clientIdPublic: string;
  secretPrefix: string;
  grantTypes: string[];
  scopes: string[];
  status: 'active' | 'revoked';
  createdAtIso: string;
}

export interface AuditEventRecord {
  id: string;
  apiId?: string;
  apiName?: string;
  actor: string;
  event: string;
  category: 'PROXY' | 'PLAN' | 'SECURITY' | 'DEPLOYMENT' | 'PORTAL';
  environment: EnvironmentId;
  timestamp: string;
  detail: string;
  revision?: string;
}

export interface GatewayLogEntry {
  id: string;
  apiId: string;
  method: HttpMethod;
  path: string;
  status: number;
  latencyMs: number;
  entrypoint: string;
  pqcCipher: string;
  upstreamNode: string;
  timestamp: string;
}

export interface BroadcastMessage {
  id: string;
  title: string;
  channel: 'PORTAL_NOTIFICATION' | 'WEBHOOK' | 'EMAIL';
  audience: string;
  body: string;
  sentAt: string;
}

export interface GatewayExecutionTrace {
  status: number;
  statusText: string;
  latencyMs: number;
  selectedNode: string;
  pqcHandshake: string;
  mtlsIdentity: string;
  rateLimitRemaining: number;
  rateLimitTotal: number;
  converterApplied: ConverterMode;
  responseContentType: string;
  responseHeaders: Record<string, string>;
  responseBody: string;
  executedAt: string;
  isFromGateway?: boolean;
  rateLimitObserved?: boolean;
  diagnosticMessage?: string | null;
}

export interface HostInfraConfig {
  pgHost: string;
  pgPort: number;
  pgDatabase: string;
  pgSslMode: 'disable' | 'prefer' | 'require';
  pgMaxConnections: number;
  redisHost: string;
  redisPort: number;
  redisDb: number;
  redisKeyPrefix: string;
}

