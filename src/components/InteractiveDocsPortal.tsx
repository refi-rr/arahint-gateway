import React, { useEffect, useMemo, useState } from 'react';
import { User } from 'firebase/auth';
import { AlertTriangle, Check, Copy, FileText, KeyRound, Play, Shield, Terminal, Trash2 } from 'lucide-react';
import { IntegrationMarkdownModal } from './IntegrationMarkdownModal';
import {
  ApiSubscriptionRecord,
  fetchGatewayHealth,
  GatewayHealthProbeResponse,
  pgCreateSubscription,
  pgExecutePortalRequest,
  pgListSubscriptions,
  pgRevokeSubscription,
  StorageMode,
} from '../lib/controlPlaneApi';
import {
  ApiPlan,
  GatewayExecutionTrace,
  GatewayLogEntry,
  GatewayService,
  HttpMethod,
  MappedRoute,
  Tenant,
  UserRole,
} from '../types/gateway';
import {
  convertPayload,
  evaluateRateLimit,
  generateCodeSnippet,
  selectUpstreamNode,
} from '../utils/gatewayEngine';
import { diagnoseLiveGatewayResponse } from '../utils/liveGatewayDiagnostics';

interface InteractiveDocsPortalProps {
  role: UserRole;
  storageMode?: StorageMode;
  firebaseUser?: User | null;
  tenants: Tenant[];
  activeTenantId: string;
  services: GatewayService[];
  gatewayBaseUrl?: string;
  initialServiceId?: string | null;
  onSelectTenant: (tenantId: string) => void;
  onRecordLog?: (entry: GatewayLogEntry) => void;
}

const METHOD_COLOR: Record<HttpMethod, string> = {
  GET: 'text-emerald-700 dark:text-emerald-400',
  POST: 'text-blue-700 dark:text-blue-400',
  PUT: 'text-amber-700 dark:text-amber-400',
  PATCH: 'text-violet-700 dark:text-violet-400',
  DELETE: 'text-red-700 dark:text-red-400',
};

export const InteractiveDocsPortal: React.FC<InteractiveDocsPortalProps> = ({
  role,
  storageMode = 'firestore',
  firebaseUser = null,
  tenants,
  activeTenantId,
  services,
  gatewayBaseUrl,
  initialServiceId,
  onSelectTenant,
  onRecordLog,
}) => {
  const tenant = tenants.find((t) => t.id === activeTenantId) || tenants[0];
  const tenantServices = useMemo(
    () => services.filter((s) => s.tenantId === tenant?.id),
    [services, tenant?.id]
  );

  const [selectedServiceId, setSelectedServiceId] = useState<string>(
    initialServiceId || tenantServices[0]?.id || ''
  );
  const selectedService =
    tenantServices.find((s) => s.id === selectedServiceId) || tenantServices[0];

  const [selectedRouteId, setSelectedRouteId] = useState<string>(
    selectedService?.routes[0]?.id || ''
  );
  const selectedRoute: MappedRoute | undefined =
    selectedService?.routes.find((r) => r.id === selectedRouteId) ||
    selectedService?.routes[0];

  const [paramValues, setParamValues] = useState<Record<string, string>>({});
  const [bearerToken, setBearerToken] = useState('');
  const [subscriptions, setSubscriptions] = useState<
    Record<
      string,
      { id?: string; planId: string; planName: string; securityType: ApiPlan['securityType']; credential: string; issuedAt: string }
    >
  >({});
  const [persistedSubs, setPersistedSubs] = useState<ApiSubscriptionRecord[]>([]);
  const [subError, setSubError] = useState<string | null>(null);
  const [issuingKey, setIssuingKey] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);
  const [mdModalOpen, setMdModalOpen] = useState(false);
  const [bodyDraft, setBodyDraft] = useState<string>(selectedRoute?.requestBodyExample || '');
  const [snippetLang, setSnippetLang] = useState<'curl' | 'typescript' | 'rust'>('curl');
  const [copiedSnippet, setCopiedSnippet] = useState(false);

  // Live Gateway vs Dry-Run Preview toggle
  const canUseLiveGateway = storageMode === 'postgres' && Boolean(firebaseUser);
  const [execMode, setExecMode] = useState<'live' | 'dryrun'>(canUseLiveGateway ? 'live' : 'dryrun');
  const [sending, setSending] = useState(false);
  const [rateBuckets, setRateBuckets] = useState<Record<string, number[]>>({});
  const [lbSeq, setLbSeq] = useState(0);
  const [trace, setTrace] = useState<GatewayExecutionTrace | null>(null);
  const [lastTargetUrl, setLastTargetUrl] = useState<string | null>(null);
  const [gatewayHealth, setGatewayHealth] = useState<GatewayHealthProbeResponse | null>(null);

  const activeSubscription = selectedService ? subscriptions[selectedService.id] : undefined;

  useEffect(() => {
    setExecMode(canUseLiveGateway ? 'live' : 'dryrun');
  }, [canUseLiveGateway]);

  useEffect(() => {
    if (!canUseLiveGateway || !firebaseUser) {
      setGatewayHealth(null);
      return;
    }
    let cancelled = false;
    fetchGatewayHealth(firebaseUser)
      .then((res) => {
        if (!cancelled) setGatewayHealth(res);
      })
      .catch(() => {
        if (!cancelled) setGatewayHealth(null);
      });
    return () => {
      cancelled = true;
    };
  }, [canUseLiveGateway, firebaseUser]);

  useEffect(() => {
    if (!canUseLiveGateway || !firebaseUser || !selectedService) {
      setPersistedSubs([]);
      return;
    }
    let cancelled = false;
    pgListSubscriptions(firebaseUser, selectedService.id)
      .then((rows) => {
        if (!cancelled) setPersistedSubs(rows);
      })
      .catch(() => {
        if (!cancelled) setPersistedSubs([]);
      });
    return () => {
      cancelled = true;
    };
  }, [canUseLiveGateway, firebaseUser, selectedService?.id]);

  const handleSubscribePlan = async (plan: ApiPlan) => {
    if (!selectedService || !tenant) return;
    setSubError(null);

    if (canUseLiveGateway && firebaseUser && plan.securityType !== 'KEY_LESS') {
      setIssuingKey(true);
      try {
        const res = await pgCreateSubscription(firebaseUser, selectedService.id, {
          planName: plan.name,
          securityType: plan.securityType,
          rateLimitRpm: plan.rateLimitRpm,
          quotaPerDay: plan.quotaPerDay,
        });
        setSubscriptions((prev) => ({
          ...prev,
          [selectedService.id]: {
            id: res.subscription.id,
            planId: plan.id,
            planName: plan.name,
            securityType: plan.securityType,
            credential: res.apiKey,
            issuedAt: new Date().toLocaleTimeString(),
          },
        }));
        setPersistedSubs((prev) => [res.subscription, ...prev]);
        setBearerToken(res.apiKey);
        setCopiedKey(false);
        setTrace(null);
      } catch (err) {
        setSubError(err instanceof Error ? err.message : 'Failed to issue API key.');
      } finally {
        setIssuingKey(false);
      }
      return;
    }

    const issued =
      plan.securityType === 'KEY_LESS'
        ? ''
        : `ag_preview_${tenant.slug}_${Math.random().toString(36).slice(2, 10)}`;

    setSubscriptions((prev) => ({
      ...prev,
      [selectedService.id]: {
        planId: plan.id,
        planName: plan.name,
        securityType: plan.securityType,
        credential: issued,
        issuedAt: new Date().toLocaleTimeString(),
      },
    }));
    setBearerToken(issued);
    setCopiedKey(false);
    setTrace(null);
  };

  const handleRevokeSubscription = async (subId?: string) => {
    if (!selectedService) return;
    const targetId = subId || activeSubscription?.id;
    if (canUseLiveGateway && firebaseUser && targetId) {
      try {
        await pgRevokeSubscription(firebaseUser, targetId);
        setPersistedSubs((prev) =>
          prev.map((s) => (s.id === targetId ? { ...s, status: 'REVOKED' } : s))
        );
      } catch (err) {
        setSubError(err instanceof Error ? err.message : 'Failed to revoke key.');
        return;
      }
    }
    if (!subId || subId === activeSubscription?.id) {
      setSubscriptions((prev) => {
        const next = { ...prev };
        delete next[selectedService.id];
        return next;
      });
      setBearerToken('');
      setTrace(null);
    }
  };

  useEffect(() => {
    if (initialServiceId && tenantServices.some((s) => s.id === initialServiceId)) {
      setSelectedServiceId(initialServiceId);
    }
  }, [initialServiceId, tenantServices]);

  useEffect(() => {
    if (selectedService) {
      const existingSub = subscriptions[selectedService.id];
      setBearerToken(existingSub ? existingSub.credential : '');
    }
  }, [selectedService?.id]);

  useEffect(() => {
    if (selectedRoute) {
      setBodyDraft(selectedRoute.requestBodyExample || '');
      const defaults: Record<string, string> = {};
      for (const p of selectedRoute.params) {
        defaults[p.name] = p.example || `sample_${p.name}`;
      }
      setParamValues(defaults);
      setTrace(null);
      setLastTargetUrl(null);
    }
  }, [selectedRoute?.id]);

  const resolvedGatewayPath = useMemo(() => {
    if (!selectedRoute) return '';
    let path = selectedRoute.gatewayPath;
    for (const p of selectedRoute.params) {
      if (p.in === 'path') {
        path = path.replace(`{${p.name}}`, encodeURIComponent(paramValues[p.name] || p.example || '123'));
      }
    }
    const queryParams = selectedRoute.params
      .filter((p) => p.in === 'query' && paramValues[p.name])
      .map((p) => `${encodeURIComponent(p.name)}=${encodeURIComponent(paramValues[p.name])}`);
    return queryParams.length > 0 ? `${path}?${queryParams.join('&')}` : path;
  }, [selectedRoute, paramValues]);

  const resolvedRelativePath = useMemo(() => {
    if (!selectedRoute) return '/';
    let path = selectedRoute.upstreamPath || '/';
    for (const p of selectedRoute.params) {
      if (p.in === 'path') {
        path = path.replace(`{${p.name}}`, encodeURIComponent(paramValues[p.name] || p.example || '123'));
      }
    }
    const queryParams = selectedRoute.params
      .filter((p) => p.in === 'query' && paramValues[p.name])
      .map((p) => `${encodeURIComponent(p.name)}=${encodeURIComponent(paramValues[p.name])}`);
    return queryParams.length > 0 ? `${path}?${queryParams.join('&')}` : path;
  }, [selectedRoute, paramValues]);

  const effectiveGatewayBase = (gatewayBaseUrl || 'https://api-gateway.arahint.id').replace(/\/+$/, '');

  const codeSnippet = useMemo(() => {
    if (!selectedRoute) return '';
    return generateCodeSnippet(
      snippetLang,
      effectiveGatewayBase,
      { ...selectedRoute, gatewayPath: resolvedGatewayPath },
      bearerToken,
      bodyDraft
    );
  }, [snippetLang, effectiveGatewayBase, selectedRoute, resolvedGatewayPath, bearerToken, bodyDraft]);

  const handleExecuteRequest = async () => {
    if (!selectedService || !selectedRoute || !tenant) return;
    setLastTargetUrl(null);

    // Live Gateway Mode: real HTTP call via SSRF-safe server proxy to Rust Data Plane
    if (execMode === 'live' && canUseLiveGateway && firebaseUser) {
      setSending(true);
      try {
        const hdrs: Record<string, string> = { Accept: 'application/json, application/xml, text/plain' };
        const trimmedCred = bearerToken.trim();
        if (trimmedCred) {
          if (trimmedCred.startsWith('ag_key_')) {
            hdrs['X-Api-Key'] = trimmedCred;
          } else {
            hdrs['Authorization'] = trimmedCred.startsWith('Bearer ')
              ? trimmedCred
              : `Bearer ${trimmedCred}`;
          }
        }
        if (['POST', 'PUT', 'PATCH'].includes(selectedRoute.method) && bodyDraft.trim()) {
          hdrs['Content-Type'] = 'application/json';
        }
        const liveRes = await pgExecutePortalRequest(firebaseUser, {
          serviceId: selectedService.id,
          method: selectedRoute.method,
          path: resolvedRelativePath,
          headers: hdrs,
          body: ['POST', 'PUT', 'PATCH'].includes(selectedRoute.method) ? bodyDraft : undefined,
        });
        setLastTargetUrl(liveRes.targetUrl);
        const diagnosis = diagnoseLiveGatewayResponse(
          liveRes.status,
          liveRes.headers,
          liveRes.body
        );
        setTrace({
          status: liveRes.status,
          statusText: liveRes.statusText,
          latencyMs: liveRes.latencyMs,
          selectedNode: diagnosis.nodeLabel,
          pqcHandshake: diagnosis.pqcLabel,
          mtlsIdentity: diagnosis.meshLabel,
          rateLimitRemaining: diagnosis.rateLimitRemaining ?? 0,
          rateLimitTotal: selectedService.rateLimitRpm,
          rateLimitObserved: diagnosis.rateLimitObserved,
          isFromGateway: diagnosis.isFromGateway,
          diagnosticMessage: diagnosis.diagnosticMessage,
          converterApplied: selectedService.converterMode,
          responseContentType: liveRes.headers['content-type'] || 'application/json',
          responseHeaders: liveRes.headers,
          responseBody: liveRes.body,
          executedAt: new Date().toLocaleTimeString(),
        });
      } catch (err) {
        setTrace({
          status: 502,
          statusText: 'Bad Gateway',
          latencyMs: 0,
          selectedNode: 'unreachable',
          pqcHandshake: 'n/a (request failed)',
          mtlsIdentity: 'live-error',
          rateLimitRemaining: 0,
          rateLimitTotal: selectedService.rateLimitRpm,
          rateLimitObserved: false,
          isFromGateway: false,
          diagnosticMessage:
            err instanceof Error ? err.message : 'Unable to reach live gateway.',
          converterApplied: selectedService.converterMode,
          responseContentType: 'application/json',
          responseHeaders: {},
          responseBody: JSON.stringify(
            {
              error: 'gateway_unreachable',
              message: err instanceof Error ? err.message : 'Unable to reach live gateway.',
            },
            null,
            2
          ),
          executedAt: new Date().toLocaleTimeString(),
        });
      } finally {
        setSending(false);
      }
      return;
    }

    const now = Date.now();
    const pqcHandshake =
      tenant.pqcProfile === 'strict_mlkem1024'
        ? 'TLSv1.3 / ML-KEM-1024 + ML-DSA-87'
        : tenant.pqcProfile === 'hybrid_x25519_mlkem768'
          ? 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65'
          : 'TLSv1.3 / X25519';

    const emitLog = (status: number, latencyMs: number, upstreamNode: string) => {
      const activeEp =
        selectedService.entrypoints.find((e) => e.enabled)?.name || 'HTTP Proxy';
      onRecordLog?.({
        id: `log_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
        apiId: selectedService.id,
        method: selectedRoute.method,
        path: resolvedGatewayPath,
        status,
        latencyMs,
        entrypoint: activeEp,
        pqcCipher: pqcHandshake.replace('TLSv1.3 / ', ''),
        upstreamNode,
        timestamp: new Date().toLocaleTimeString(),
      });
    };

    // 1. Service Status Check
    if (selectedService.status !== 'active') {
      emitLog(503, 1.4, 'none');
      setTrace({
        status: 503,
        statusText: 'Service Paused',
        latencyMs: 1.4,
        selectedNode: 'none',
        pqcHandshake,
        mtlsIdentity: 'unrouted',
        rateLimitRemaining: selectedService.rateLimitRpm,
        rateLimitTotal: selectedService.rateLimitRpm,
        converterApplied: selectedService.converterMode,
        responseContentType: 'application/json',
        responseHeaders: { 'X-Aegis-Gateway': 'Pingora-Rust', 'X-Aegis-Crypto': pqcHandshake },
        responseBody: JSON.stringify(
          { error: 'service_paused', message: `Service "${selectedService.name}" is currently paused.` },
          null,
          2
        ),
        executedAt: new Date().toLocaleTimeString(),
      });
      return;
    }

    // 2. Plan Key / OAuth2 Enforcement (allows KEY_LESS subscribed plan through without token)
    const isKeylessSubscribed = activeSubscription?.securityType === 'KEY_LESS';
    if (
      (selectedService.oauthRequired || selectedRoute.requiresAuth) &&
      !isKeylessSubscribed &&
      !bearerToken.trim()
    ) {
      emitLog(401, 0.9, 'edge-auth-filter');
      setTrace({
        status: 401,
        statusText: 'Unauthorized',
        latencyMs: 0.9,
        selectedNode: 'edge-auth-filter',
        pqcHandshake,
        mtlsIdentity: 'unauthenticated',
        rateLimitRemaining: selectedService.rateLimitRpm,
        rateLimitTotal: selectedService.rateLimitRpm,
        converterApplied: 'passthrough',
        responseContentType: 'application/json',
        responseHeaders: {
          'WWW-Authenticate': 'Bearer realm="aegisgate"',
          'X-Aegis-Crypto': pqcHandshake,
        },
        responseBody: JSON.stringify(
          {
            error: 'unauthorized',
            message: 'Missing OAuth2 Bearer token for protected tenant endpoint.',
            requiredScopes: selectedRoute.scopes,
          },
          null,
          2
        ),
        executedAt: new Date().toLocaleTimeString(),
      });
      return;
    }

    // 3. Sliding Window Rate Limiter
    const rlKey = `${tenant.slug}:${selectedService.slug}`;
    const rl = evaluateRateLimit(rateBuckets, rlKey, selectedService.rateLimitRpm, now);
    setRateBuckets(rl.nextState);
    if (!rl.allowed) {
      emitLog(429, 0.7, 'pingora-rate-limiter');
      setTrace({
        status: 429,
        statusText: 'Too Many Requests',
        latencyMs: 0.7,
        selectedNode: 'pingora-rate-limiter',
        pqcHandshake,
        mtlsIdentity: 'throttled-at-edge',
        rateLimitRemaining: 0,
        rateLimitTotal: selectedService.rateLimitRpm,
        converterApplied: 'passthrough',
        responseContentType: 'application/json',
        responseHeaders: {
          'X-RateLimit-Limit': String(selectedService.rateLimitRpm),
          'X-RateLimit-Remaining': '0',
          'Retry-After': String(rl.retryAfterSec),
          'X-Aegis-Crypto': pqcHandshake,
        },
        responseBody: JSON.stringify(
          {
            error: 'rate_limit_exceeded',
            limitRpm: selectedService.rateLimitRpm,
            retryAfterSeconds: rl.retryAfterSec,
          },
          null,
          2
        ),
        executedAt: new Date().toLocaleTimeString(),
      });
      return;
    }

    // 4. Load Balancer Node Selection
    const picked = selectUpstreamNode(
      selectedService.upstreamNodes,
      selectedService.loadBalancerAlgo,
      lbSeq,
      resolvedGatewayPath
    );
    setLbSeq((n) => n + 1);

    if (!picked) {
      emitLog(503, 1.8, 'circuit-open');
      setTrace({
        status: 503,
        statusText: 'No Healthy Upstreams',
        latencyMs: 1.8,
        selectedNode: 'none',
        pqcHandshake,
        mtlsIdentity: 'circuit-open',
        rateLimitRemaining: rl.remaining,
        rateLimitTotal: selectedService.rateLimitRpm,
        converterApplied: selectedService.converterMode,
        responseContentType: 'application/json',
        responseHeaders: { 'X-Aegis-Crypto': pqcHandshake },
        responseBody: JSON.stringify(
          { error: 'upstream_unavailable', message: 'All upstream nodes are currently draining.' },
          null,
          2
        ),
        executedAt: new Date().toLocaleTimeString(),
      });
      return;
    }

    // 5. Message Converter
    const converted = convertPayload(selectedRoute.responseExample, selectedService.converterMode);
    const finalBody = converted.ok ? converted.output : selectedRoute.responseExample;
    const finalContentType = converted.ok ? converted.contentType : 'application/json';
    const finalStatus = selectedRoute.method === 'POST' ? 201 : 200;
    const finalLatency = Number((2.1 + (lbSeq % 5) * 0.4).toFixed(1));
    emitLog(finalStatus, finalLatency, `${picked.host}:${picked.port}`);

    setTrace({
      status: finalStatus,
      statusText: selectedRoute.method === 'POST' ? 'Created' : 'OK',
      latencyMs: finalLatency,
      selectedNode: `${picked.host}:${picked.port} (${picked.region})`,
      pqcHandshake,
      mtlsIdentity: selectedService.meshMtlsEnabled ? picked.spiffeId : 'mTLS disabled',
      rateLimitRemaining: rl.remaining,
      rateLimitTotal: selectedService.rateLimitRpm,
      converterApplied: selectedService.converterMode,
      responseContentType: finalContentType,
      responseHeaders: {
        'Content-Type': finalContentType,
        'X-Aegis-Upstream': `${picked.host}:${picked.port}`,
        'X-Aegis-LB-Strategy': selectedService.loadBalancerAlgo,
        'X-Aegis-Crypto': pqcHandshake,
        'X-RateLimit-Limit': String(selectedService.rateLimitRpm),
        'X-RateLimit-Remaining': String(rl.remaining),
      },
      responseBody: finalBody,
      executedAt: new Date().toLocaleTimeString(),
    });
  };

  return (
    <div className="space-y-6">
      {/* Portal Header Bar */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl px-5 sm:px-6 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Interactive API Documentation — {tenant?.name || 'No Tenant Provisioned'}
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 leading-relaxed">
            Auto-generated from uploaded <code className="font-mono">openapi.json</code> specifications
            {tenant ? (
              <>
                {' '}· Base URL:{' '}
                <code className="font-mono text-slate-700 dark:text-slate-300 break-all">
                  {effectiveGatewayBase}/t/{tenant.slug}
                </code>
              </>
            ) : null}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {gatewayHealth && (
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono rounded-md border ${
                gatewayHealth.dataPlane.reachable
                  ? 'border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300'
                  : 'border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/40 text-amber-800 dark:text-amber-300'
              }`}
            >
              {gatewayHealth.dataPlane.reachable
                ? `Gateway UP (${gatewayHealth.dataPlane.latencyMs}ms)`
                : `Gateway DOWN (${gatewayHealth.dataPlane.error || 'unreachable'})`}
            </span>
          )}
          {selectedService && tenant && (
            <button
              type="button"
              onClick={() => setMdModalOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-indigo-200 dark:border-indigo-800 bg-indigo-50/70 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 hover:bg-indigo-100 dark:hover:bg-indigo-900/50 transition-colors whitespace-nowrap"
            >
              <FileText className="w-3.5 h-3.5" />
              Export Integration .md
            </button>
          )}
          {tenants.length > 0 && (
            <div className="flex items-center gap-2">
              <label htmlFor="portal-tenant-switch" className="text-xs font-medium text-slate-600 dark:text-slate-400">
                Tenant Portal:
              </label>
              <select
                id="portal-tenant-switch"
                value={tenant?.id || ''}
                onChange={(e) => {
                  onSelectTenant(e.target.value);
                  setTrace(null);
                }}
                className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              >
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>
      </div>

      {tenantServices.length === 0 ? (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-12 text-center">
          <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
            {tenant
              ? `No API documentation published for ${tenant.name} yet`
              : 'No tenants or APIs published yet'}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            {role === 'admin'
              ? 'Provision a tenant and import an openapi.json specification in APIs to generate interactive documentation automatically.'
              : 'Interactive API documentation will appear here once an administrator publishes an API.'}
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Left Column: Auto-Generated Endpoint Tree */}
          <aside className="xl:col-span-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden min-w-0">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
              Published Services &amp; Endpoints
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-[380px] xl:max-h-none overflow-y-auto">
              {tenantServices.map((svc) => (
                <div key={svc.id} className="p-3 space-y-1.5">
                  <div className="px-2 flex items-baseline justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {svc.name}
                    </span>
                    <span className="text-[11px] font-mono text-slate-400 shrink-0">
                      v{svc.version}
                    </span>
                  </div>
                  <div className="space-y-0.5">
                    {svc.routes.map((rt) => {
                      const active = selectedRoute?.id === rt.id && selectedService?.id === svc.id;
                      return (
                        <button
                          key={rt.id}
                          type="button"
                          title={rt.upstreamPath}
                          onClick={() => {
                            setSelectedServiceId(svc.id);
                            setSelectedRouteId(rt.id);
                          }}
                          className={`w-full text-left px-2.5 py-2 rounded-lg transition-colors flex items-center gap-2.5 min-w-0 ${
                            active
                              ? 'bg-blue-50 dark:bg-blue-950/40 text-slate-900 dark:text-slate-100'
                              : 'hover:bg-slate-50 dark:hover:bg-slate-800/50 text-slate-700 dark:text-slate-300'
                          }`}
                        >
                          <span
                            className={`font-mono text-[11px] font-semibold w-12 shrink-0 ${METHOD_COLOR[rt.method]}`}
                          >
                            {rt.method}
                          </span>
                          <span className="text-xs font-mono break-all xl:truncate">{rt.upstreamPath}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          </aside>

          {/* Right Column: Client Key Subscription + Interactive Runner & Code Snippets */}
          {selectedService && selectedRoute && (
            <div className="xl:col-span-8 space-y-6 min-w-0">
              {/* Step 1: Client Plan Subscription & API Key Issuance */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                      <KeyRound className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                      Step 1: Subscribe to API Plan &amp; Obtain Client Key
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      Clients must subscribe to a published plan to receive an API Key or OAuth2 Token before accessing backend endpoints.
                    </p>
                  </div>
                  {activeSubscription ? (
                    <span
                      data-testid="active-subscription-badge"
                      className="text-[11px] font-mono font-semibold px-2.5 py-1 rounded-md bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800"
                    >
                      Subscribed · {activeSubscription.securityType}
                    </span>
                  ) : (
                    <span className="text-[11px] font-mono px-2.5 py-1 rounded-md bg-amber-50 dark:bg-amber-950/50 text-amber-700 dark:text-amber-300 border border-amber-200 dark:border-amber-800">
                      No Key Issued (401 on protected routes)
                    </span>
                  )}
                </div>

                {activeSubscription ? (
                  <div className="rounded-lg border border-emerald-200 dark:border-emerald-900 bg-emerald-50/50 dark:bg-emerald-950/20 p-3.5 flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0 space-y-1">
                      <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {activeSubscription.planName}{' '}
                        <span className="font-normal text-slate-500">· issued at {activeSubscription.issuedAt}</span>
                      </p>
                      <p className="text-xs font-mono text-emerald-800 dark:text-emerald-300 break-all">
                        {activeSubscription.securityType === 'KEY_LESS'
                          ? 'Keyless open access enabled for this API'
                          : activeSubscription.credential}
                      </p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {activeSubscription.credential && (
                        <button
                          type="button"
                          onClick={() => {
                            void navigator.clipboard?.writeText(activeSubscription.credential);
                            setCopiedKey(true);
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200"
                        >
                          {copiedKey ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                          {copiedKey ? 'Copied' : 'Copy Key'}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void handleRevokeSubscription()}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-red-200 dark:border-red-900 text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        Revoke
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-stretch">
                    {selectedService.plans.map((plan) => (
                      <div
                        key={plan.id}
                        className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 flex flex-col gap-3 min-w-0 h-full"
                      >
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                              {plan.name}
                            </span>
                            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-indigo-50 dark:bg-indigo-950 text-indigo-700 dark:text-indigo-300 shrink-0">
                              {plan.securityType}
                            </span>
                          </div>
                          <p className="text-[11px] text-slate-500 dark:text-slate-400">
                            {plan.rateLimitRpm} rpm · {plan.quotaPerDay.toLocaleString()} req/day
                          </p>
                        </div>
                        {role === 'admin' ? (
                          <button
                            type="button"
                            disabled={issuingKey}
                            onClick={() => void handleSubscribePlan(plan)}
                            className="mt-auto w-full px-3 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors disabled:opacity-50"
                          >
                            {issuingKey
                              ? 'Issuing Key…'
                              : `Subscribe & Issue ${plan.securityType === 'KEY_LESS' ? 'Access' : 'Key'}`}
                          </button>
                        ) : (
                          <span className="mt-auto text-[11px] font-medium text-slate-500 dark:text-slate-400">
                            Read-only preview (key issuance restricted to admins)
                          </span>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                {subError && <p className="text-xs text-red-600 dark:text-red-400">{subError}</p>}

                {persistedSubs.length > 0 && (
                  <div className="border-t border-slate-200 dark:border-slate-800 pt-3 space-y-1.5">
                    <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                      Persisted PostgreSQL Subscriptions ({persistedSubs.length})
                    </p>
                    <div className="space-y-1">
                      {persistedSubs.slice(0, 5).map((sub) => (
                        <div
                          key={sub.id}
                          className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-600 dark:text-slate-400"
                        >
                          <span>
                            {sub.keyPrefix}… · {sub.planName} ({sub.status})
                          </span>
                          {role === 'admin' && sub.status === 'ACTIVE' && (
                            <button
                              type="button"
                              onClick={() => void handleRevokeSubscription(sub.id)}
                              className="text-red-600 dark:text-red-400 hover:underline"
                            >
                              Revoke
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
                <div className="px-5 sm:px-6 py-4 border-b border-slate-200 dark:border-slate-800 space-y-3">
                  <div className="flex flex-col gap-3">
                    <div className="flex items-start gap-2.5 min-w-0">
                      <span className={`font-mono text-xs sm:text-sm font-semibold shrink-0 pt-0.5 ${METHOD_COLOR[selectedRoute.method]}`}>
                        {selectedRoute.method}
                      </span>
                      <code
                        title={resolvedGatewayPath}
                        className="text-xs sm:text-sm font-mono text-slate-900 dark:text-slate-100 break-all leading-snug"
                      >
                        {resolvedGatewayPath}
                      </code>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-slate-950 text-[11px]">
                        <button
                          type="button"
                          disabled={!canUseLiveGateway}
                          onClick={() => setExecMode('live')}
                          className={`px-2.5 py-1 rounded-md font-medium transition-colors whitespace-nowrap disabled:opacity-40 ${
                            execMode === 'live'
                              ? 'bg-emerald-600 text-white'
                              : 'text-slate-600 dark:text-slate-400'
                          }`}
                        >
                          Live Gateway
                        </button>
                        <button
                          type="button"
                          onClick={() => setExecMode('dryrun')}
                          className={`px-2.5 py-1 rounded-md font-medium transition-colors whitespace-nowrap ${
                            execMode === 'dryrun'
                              ? 'bg-slate-700 text-white'
                              : 'text-slate-600 dark:text-slate-400'
                          }`}
                        >
                          Dry-Run Preview
                        </button>
                      </div>
                      <button
                        type="button"
                        disabled={sending}
                        onClick={() => void handleExecuteRequest()}
                        className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
                      >
                        <Play className="w-3.5 h-3.5" />
                        {sending ? 'Sending…' : 'Send Request'}
                      </button>
                    </div>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                    {selectedRoute.summary} · Mode:{' '}
                    <span className="font-medium text-slate-700 dark:text-slate-200">
                      {execMode === 'live' ? 'Live Rust Pingora Proxy' : 'Dry-Run Local Preview'}
                    </span>
                  </p>
                  {lastTargetUrl && (
                    <div className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-[11px] font-mono text-slate-600 dark:text-slate-400 break-all">
                      Target: {lastTargetUrl}
                    </div>
                  )}
                </div>

                <div className="p-5 sm:p-6 space-y-5">
                  {/* Auth Header */}
                  {(selectedService.oauthRequired || selectedRoute.requiresAuth) && (
                    <div>
                      <div className="flex items-center justify-between mb-1">
                        <label
                          htmlFor="docs-bearer-token"
                          className="text-xs font-medium text-slate-700 dark:text-slate-300 flex items-center gap-1.5"
                        >
                          <Shield className="w-3.5 h-3.5 text-indigo-700 dark:text-indigo-400" />
                          Client API Key / OAuth2 Bearer Token
                          {selectedRoute.scopes.length > 0 && (
                            <span className="font-mono text-slate-400 font-normal">
                              ({selectedRoute.scopes.join(', ')})
                            </span>
                          )}
                        </label>
                        {bearerToken && (
                          <button
                            type="button"
                            onClick={() => setBearerToken('')}
                            className="text-xs text-slate-500 hover:text-red-600 dark:hover:text-red-400"
                          >
                            Clear Key (test 401)
                          </button>
                        )}
                      </div>
                      <input
                        id="docs-bearer-token"
                        type="text"
                        value={bearerToken}
                        onChange={(e) => setBearerToken(e.target.value)}
                        placeholder="Subscribe to a Plan above to auto-issue a key, or leave empty to test 401 Unauthorized"
                        className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                      />
                    </div>
                  )}

                  {/* Parameters */}
                  {selectedRoute.params.length > 0 && (
                    <div className="space-y-2.5">
                      <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        Parameters
                      </p>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        {selectedRoute.params.map((param) => (
                          <div key={param.name}>
                            <label
                              htmlFor={`param-${param.name}`}
                              className="block text-xs text-slate-600 dark:text-slate-400 mb-1"
                            >
                              <span className="font-mono text-slate-900 dark:text-slate-100">{param.name}</span>
                              {' · '}
                              {param.in}
                              {param.required ? ' · required' : ''}
                            </label>
                            <input
                              id={`param-${param.name}`}
                              type="text"
                              value={paramValues[param.name] || ''}
                              onChange={(e) =>
                                setParamValues((prev) => ({
                                  ...prev,
                                  [param.name]: e.target.value,
                                }))
                              }
                              className="w-full px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                            />
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Request Body */}
                  {['POST', 'PUT', 'PATCH'].includes(selectedRoute.method) && (
                    <div>
                      <label
                        htmlFor="docs-request-body"
                        className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
                      >
                        Request Body (application/json)
                      </label>
                      <textarea
                        id="docs-request-body"
                        rows={5}
                        value={bodyDraft}
                        onChange={(e) => setBodyDraft(e.target.value)}
                        className="w-full p-3 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                      />
                    </div>
                  )}

                  {/* Execution Trace Response */}
                  {trace && (
                    <div
                      data-testid="docs-execution-trace"
                      className="border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden min-w-0"
                    >
                      <div className="px-4 py-3 bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs font-mono tabular-nums">
                        <span
                          className={`font-semibold ${
                            trace.status < 300
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : trace.status === 429
                                ? 'text-amber-700 dark:text-amber-400'
                                : 'text-red-600 dark:text-red-400'
                          }`}
                        >
                          HTTP {trace.status} {trace.statusText}
                        </span>
                        <span className="text-slate-500 dark:text-slate-400 break-all">
                          {trace.latencyMs}ms · Node: {trace.selectedNode}
                          {trace.rateLimitObserved !== false && (
                            <>
                              {' '}· Quota: {trace.rateLimitRemaining}/{trace.rateLimitTotal}
                            </>
                          )}
                        </span>
                      </div>

                      {trace.diagnosticMessage && (
                        <div className="px-4 py-3 bg-amber-50 dark:bg-amber-950/40 border-b border-amber-200 dark:border-amber-900/70 flex items-start gap-2 text-xs text-amber-900 dark:text-amber-200 leading-relaxed">
                          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                          <span>{trace.diagnosticMessage}</span>
                        </div>
                      )}

                      <div className="px-4 py-2.5 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 text-[11px] font-mono text-slate-600 dark:text-slate-400 flex flex-wrap gap-x-4 gap-y-1 break-all">
                        <span>PQC: {trace.pqcHandshake}</span>
                        <span>Mesh: {trace.mtlsIdentity}</span>
                        <span>Content-Type: {trace.responseContentType}</span>
                      </div>

                      <pre className="p-4 text-xs font-mono bg-slate-950 text-slate-100 overflow-x-auto max-h-64 leading-relaxed">
                        {trace.responseBody}
                      </pre>
                    </div>
                  )}
                </div>
              </div>

              {/* Auto-Generated Client Snippets */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
                <div className="px-6 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <Terminal className="w-4 h-4 text-slate-500" />
                    <div className="flex items-center gap-1 p-0.5 bg-slate-100 dark:bg-slate-800 rounded-lg">
                      {(['curl', 'typescript', 'rust'] as const).map((lang) => (
                        <button
                          key={lang}
                          type="button"
                          onClick={() => {
                            setSnippetLang(lang);
                            setCopiedSnippet(false);
                          }}
                          className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                            snippetLang === lang
                              ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                              : 'text-slate-600 dark:text-slate-400'
                          }`}
                        >
                          {lang === 'curl' ? 'cURL' : lang === 'typescript' ? 'TypeScript' : 'Rust'}
                        </button>
                      ))}
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard?.writeText(codeSnippet);
                      setCopiedSnippet(true);
                    }}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white"
                  >
                    {copiedSnippet ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedSnippet ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="p-5 text-xs font-mono bg-slate-950 text-slate-100 overflow-x-auto leading-relaxed">
                  {codeSnippet}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}

      {selectedService && tenant && (
        <IntegrationMarkdownModal
          open={mdModalOpen}
          onClose={() => setMdModalOpen(false)}
          api={selectedService}
          tenant={tenant}
          allTenantServices={tenantServices}
          gatewayBaseUrl={gatewayBaseUrl}
        />
      )}
    </div>
  );
};
