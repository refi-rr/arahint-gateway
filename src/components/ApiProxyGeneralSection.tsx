import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  Copy,
  Pencil,
  Plus,
  Rocket,
  Save,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import {
  EntrypointConfig,
  GatewayService,
  HttpMethod,
  ResponseTemplateConfig,
} from '../types/gateway';
import { computeDlqBackoffMs, evaluateCorsHeaders } from '../utils/gatewayEngine';
import { ProductionBaselineSection } from './ProductionBaselineSection';

type ProxySubTab = 'entrypoints' | 'hardening' | 'cors' | 'deployments' | 'response_templates';

interface ApiProxyGeneralSectionProps {
  api: GatewayService;
  gatewayBaseUrl?: string;
  onUpdateGatewayBaseUrl?: (nextUrl: string) => void;
  actorEmail?: string;
  readOnly?: boolean;
  onUpdateApi: (apiId: string, updater: (curr: GatewayService) => GatewayService, auditSummary?: string) => void;
  onDeployApi: (apiId: string) => void;
}

const ALL_METHODS: HttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

export const ApiProxyGeneralSection: React.FC<ApiProxyGeneralSectionProps> = ({
  api,
  gatewayBaseUrl = 'https://api-gateway.arahint.id',
  onUpdateGatewayBaseUrl,
  actorEmail,
  readOnly = false,
  onUpdateApi,
  onDeployApi,
}) => {
  const [subTab, setSubTab] = useState<ProxySubTab>('entrypoints');
  const [editingEntrypointId, setEditingEntrypointId] = useState<string | null>(null);
  const [gatewayBaseDraft, setGatewayBaseDraft] = useState(gatewayBaseUrl);
  const [contextPathDraft, setContextPathDraft] = useState(api.contextPath);
  const [upstreamDraft, setUpstreamDraft] = useState(api.upstreamBaseUrl);
  const [routingError, setRoutingError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [newVhostHost, setNewVhostHost] = useState('');
  const [newVhostPath, setNewVhostPath] = useState(`/${api.slug}`);
  const [newTag, setNewTag] = useState('');
  const [testCorsOrigin, setTestCorsOrigin] = useState('https://app.example.com');
  const [selectedTemplateId, setSelectedTemplateId] = useState<string>(
    api.responseTemplates[0]?.id || ''
  );
  const [newTemplateKey, setNewTemplateKey] = useState('');
  const [deployFeedback, setDeployFeedback] = useState<string | null>(null);

  useEffect(() => {
    setGatewayBaseDraft(gatewayBaseUrl);
  }, [gatewayBaseUrl]);

  useEffect(() => {
    setContextPathDraft(api.contextPath);
    setUpstreamDraft(api.upstreamBaseUrl);
    setRoutingError(null);
  }, [api.id, api.contextPath, api.upstreamBaseUrl]);

  const effectiveGatewayBase = (gatewayBaseUrl || 'https://api-gateway.arahint.id').replace(/\/+$/, '');

  const handleCopyValue = (key: string, value: string) => {
    void navigator.clipboard?.writeText(value);
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((curr) => (curr === key ? null : curr));
    }, 1800);
  };

  const handleSaveRouting = () => {
    if (readOnly) return;
    setRoutingError(null);
    const cleanedBase = gatewayBaseDraft.trim().replace(/\/+$/, '');
    if (!/^https?:\/\//i.test(cleanedBase)) {
      setRoutingError('Gateway Base URL must start with https:// or http://');
      return;
    }
    const rawCtx = contextPathDraft.trim();
    const cleanedCtx = (rawCtx.startsWith('/') ? rawCtx : `/${rawCtx}`)
      .replace(/\/+/g, '/')
      .replace(/\/+$/, '');
    if (!/^\/[a-zA-Z0-9/_-]+$/.test(cleanedCtx)) {
      setRoutingError('Context path may only contain letters, numbers, "/", "-", and "_".');
      return;
    }
    const cleanedUpstream = upstreamDraft.trim().replace(/\/+$/, '');
    if (!/^https?:\/\//i.test(cleanedUpstream)) {
      setRoutingError('Backend Upstream URL must start with http:// or https:// (e.g. http://onemarket-api:8080).');
      return;
    }

    if (cleanedBase !== effectiveGatewayBase && onUpdateGatewayBaseUrl) {
      onUpdateGatewayBaseUrl(cleanedBase);
    }

    const hostAndPort = cleanedUpstream.replace(/^https?:\/\//i, '').split('/')[0] || 'localhost:8080';
    const lastColon = hostAndPort.lastIndexOf(':');
    const host = lastColon > 0 ? hostAndPort.slice(0, lastColon) : hostAndPort;
    const port =
      lastColon > 0
        ? Number(hostAndPort.slice(lastColon + 1)) || (cleanedUpstream.startsWith('https://') ? 443 : 80)
        : cleanedUpstream.startsWith('https://')
          ? 443
          : 80;

    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        contextPath: cleanedCtx,
        upstreamBaseUrl: cleanedUpstream,
        upstreamNodes: curr.upstreamNodes.length > 0
          ? curr.upstreamNodes.map((n, idx) => (idx === 0 ? { ...n, host, port } : n))
          : [
              {
                id: `${curr.id}_node_1`,
                host,
                port,
                weight: 1,
                activeConnections: 0,
                healthy: true,
                region: 'primary',
                spiffeId: `spiffe://aegisgate.mesh/sa/${curr.slug}`,
              },
            ],
      }),
      `Updated routing for ${api.name}: ${cleanedBase}${cleanedCtx} → ${cleanedUpstream}`
    );
  };

  const selectedTemplate: ResponseTemplateConfig | undefined =
    api.responseTemplates.find((t) => t.id === selectedTemplateId) || api.responseTemplates[0];

  const corsTestResult = useMemo(
    () => evaluateCorsHeaders(api.cors, testCorsOrigin),
    [api.cors, testCorsOrigin]
  );

  const handleToggleEntrypoint = (epId: string) => {
    if (readOnly) return;
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        entrypoints: curr.entrypoints.map((e) =>
          e.id === epId ? { ...e, enabled: !e.enabled } : e
        ),
      }),
      `Toggled entrypoint state on ${api.name}`
    );
  };

  const handleDeleteEntrypoint = (epId: string) => {
    if (readOnly) return;
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        entrypoints: curr.entrypoints.filter((e) => e.id !== epId),
      }),
      `Removed entrypoint from ${api.name}`
    );
  };

  const handleAddEntrypoint = (
    name: EntrypointConfig['name'],
    mode: EntrypointConfig['mode']
  ) => {
    if (readOnly) return;
    if (api.entrypoints.some((e) => e.name === name)) return;
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        entrypoints: [
          ...curr.entrypoints,
          {
            id: `ep_${Date.now().toString(36)}`,
            name,
            mode,
            installed: true,
            enabled: true,
            qos: 'AUTO',
            heartbeatMs: 15000,
          },
        ],
      }),
      `Added ${name} (${mode}) entrypoint to ${api.name}`
    );
  };

  const handleToggleSubEntrypoint = (subId: string) => {
    if (readOnly) return;
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        subscriptionEntrypoints: curr.subscriptionEntrypoints.map((s) =>
          s.id === subId
            ? { ...s, installed: true, enabled: s.installed ? !s.enabled : true }
            : s
        ),
      }),
      `Updated subscription webhook entrypoint on ${api.name}`
    );
  };

  const handleAddVirtualHost = (e: React.FormEvent) => {
    e.preventDefault();
    if (readOnly) return;
    if (!newVhostHost.trim()) return;
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        virtualHosts: [
          ...curr.virtualHosts,
          {
            host: newVhostHost.trim(),
            path: newVhostPath.trim().startsWith('/') ? newVhostPath.trim() : `/${newVhostPath.trim()}`,
            overrideEntrypoint: true,
          },
        ],
      }),
      `Added virtual host ${newVhostHost.trim()} to ${api.name}`
    );
    setNewVhostHost('');
  };

  const handleAddShardingTag = (e: React.FormEvent) => {
    e.preventDefault();
    if (readOnly) return;
    const cleaned = newTag.trim().toLowerCase().replace(/[^a-z0-9-_]/g, '-');
    if (!cleaned || api.shardingTags.includes(cleaned)) return;
    onUpdateApi(
      api.id,
      (curr) => ({ ...curr, shardingTags: [...curr.shardingTags, cleaned] }),
      `Added Pingora sharding tag "${cleaned}"`
    );
    setNewTag('');
  };

  const handleAddResponseTemplate = (e: React.FormEvent) => {
    e.preventDefault();
    if (readOnly) return;
    const cleaned = newTemplateKey.trim().toUpperCase().replace(/[^A-Z0-9_]/g, '_');
    if (!cleaned) return;
    const created: ResponseTemplateConfig = {
      id: `tpl_${Date.now().toString(36)}`,
      key: cleaned,
      statusCode: 400,
      contentType: 'application/json',
      body: JSON.stringify({ error: cleaned, message: 'Custom gateway response template.' }, null, 2),
    };
    onUpdateApi(
      api.id,
      (curr) => ({ ...curr, responseTemplates: [...curr.responseTemplates, created] }),
      `Created response template ${cleaned}`
    );
    setSelectedTemplateId(created.id);
    setNewTemplateKey('');
  };

  return (
    <div className="space-y-6">
      {/* Gravitee Horizontal Sub-Tab Bar (Exact Reference Match) */}
      <div
        role="tablist"
        aria-label="Proxy configuration tabs"
        className="flex items-center gap-6 border-b border-slate-200 dark:border-slate-800 overflow-x-auto"
      >
        {(
          [
            ['entrypoints', 'Entrypoints'],
            ['hardening', 'Hardening & Day-2 Ops'],
            ['cors', 'CORS'],
            ['deployments', 'Deployments'],
            ['response_templates', 'Response Templates'],
          ] as [ProxySubTab, string][]
        ).map(([tabId, label]) => {
          const active = subTab === tabId;
          return (
            <button
              key={tabId}
              role="tab"
              type="button"
              aria-selected={active}
              onClick={() => setSubTab(tabId)}
              className={`pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                active
                  ? 'border-indigo-600 text-indigo-700 dark:border-indigo-400 dark:text-indigo-300'
                  : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: ENTRYPOINTS (Exact 1:1 Gravitee Reference Structure) */}
      {subTab === 'entrypoints' && (
        <div className="space-y-6">
          {/* Card 1: Entrypoints + Context Path / Virtual Hosts */}
          <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                Entrypoints
              </h2>
              {!readOnly && (
                <button
                  type="button"
                  onClick={() =>
                    onUpdateApi(
                      api.id,
                      (curr) => ({ ...curr, virtualHostMode: !curr.virtualHostMode }),
                      `Switched ${api.name} to ${api.virtualHostMode ? 'context-path' : 'virtual-hosts'} mode`
                    )
                  }
                  className="px-4 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
                >
                  {api.virtualHostMode ? 'Switch to context-path mode' : 'Switch to virtual-hosts mode'}
                </button>
              )}
            </div>

            {!api.virtualHostMode ? (
              <div className="space-y-5">
                {/* Editable Public Gateway Base URL (DNS) */}
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label
                      htmlFor="gateway-base-url"
                      className="block text-sm font-medium text-slate-900 dark:text-slate-100"
                    >
                      Gateway Base URL (<code className="font-mono text-xs text-indigo-700 dark:text-indigo-400">GATEWAY_BASE_URL</code>)
                    </label>
                    <button
                      type="button"
                      onClick={() => handleCopyValue('base', effectiveGatewayBase)}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-700 dark:text-indigo-400 hover:underline"
                    >
                      {copiedKey === 'base' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                      {copiedKey === 'base' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Public DNS of your Rust Pingora API Gateway (set default in server <code className="font-mono">.env</code> via <code className="font-mono">GATEWAY_PUBLIC_URL</code>, or override here for docs &amp; <code className="font-mono">.md</code> export).
                  </p>
                  <input
                    id="gateway-base-url"
                    type="text"
                    disabled={readOnly}
                    value={gatewayBaseDraft}
                    onChange={(e) => setGatewayBaseDraft(e.target.value)}
                    placeholder="https://api-gateway.arahint.id"
                    className="w-full px-3.5 py-2.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-600 disabled:opacity-60"
                  />
                </div>

                {/* Context Path */}
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label
                      htmlFor="api-context-path"
                      className="block text-sm font-medium text-slate-900 dark:text-slate-100"
                    >
                      Context path (<code className="font-mono text-xs text-indigo-700 dark:text-indigo-400">GATEWAY_API_CONTEXT_PATH</code>)
                    </label>
                    <button
                      type="button"
                      onClick={() => handleCopyValue('ctx', contextPathDraft)}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-700 dark:text-indigo-400 hover:underline"
                    >
                      {copiedKey === 'ctx' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                      {copiedKey === 'ctx' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    The URL location of your API. So if your URL is{' '}
                    <strong className="font-mono text-slate-800 dark:text-slate-200 break-all">
                      {effectiveGatewayBase}
                      {contextPathDraft}
                    </strong>
                    , then{' '}
                    <strong className="font-mono text-slate-800 dark:text-slate-200 break-all">
                      {contextPathDraft}
                    </strong>{' '}
                    is the context path.
                  </p>
                  <div className="flex flex-col sm:flex-row sm:items-stretch rounded-lg border border-slate-300 dark:border-slate-700 overflow-hidden bg-white dark:bg-slate-950 focus-within:ring-2 focus-within:ring-indigo-600">
                    <span className="px-3.5 py-2 sm:py-2.5 text-xs sm:text-sm font-mono text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-slate-900 border-b sm:border-b-0 sm:border-r border-slate-300 dark:border-slate-700 whitespace-nowrap select-none">
                      {gatewayBaseDraft.trim().replace(/\/+$/, '') || effectiveGatewayBase}
                    </span>
                    <div className="flex-1 flex items-center min-w-0">
                      <input
                        id="api-context-path"
                        type="text"
                        disabled={readOnly}
                        value={contextPathDraft}
                        onChange={(e) => setContextPathDraft(e.target.value)}
                        className="flex-1 min-w-0 px-3.5 py-2.5 text-sm font-mono bg-transparent text-slate-900 dark:text-slate-100 focus:outline-none disabled:opacity-60"
                      />
                      <span className="px-3 flex items-center text-red-500 text-sm shrink-0" aria-hidden="true">
                        *
                      </span>
                    </div>
                  </div>
                </div>

                {/* Editable Backend Upstream Base URL */}
                <div className="space-y-1.5 pt-2 border-t border-slate-200 dark:border-slate-800">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label
                      htmlFor="api-upstream-url"
                      className="block text-sm font-medium text-slate-900 dark:text-slate-100"
                    >
                      Backend Upstream URL (<code className="font-mono text-xs text-indigo-700 dark:text-indigo-400">BACKEND_UPSTREAM_URL</code>)
                    </label>
                    <button
                      type="button"
                      onClick={() => handleCopyValue('upstream', upstreamDraft)}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-700 dark:text-indigo-400 hover:underline"
                    >
                      {copiedKey === 'upstream' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                      {copiedKey === 'upstream' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Real internal origin of the tenant&apos;s backend service (for example <code className="font-mono">http://onemarket-api:8080</code> on the same Docker network, or <code className="font-mono">http://host.docker.internal:&lt;port&gt;</code> on the host). Do not point this to the old public gateway to avoid proxy loops.
                  </p>
                  <input
                    id="api-upstream-url"
                    type="text"
                    disabled={readOnly}
                    value={upstreamDraft}
                    onChange={(e) => setUpstreamDraft(e.target.value)}
                    placeholder="http://onemarket-api:8080"
                    className="w-full px-3.5 py-2.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-600 disabled:opacity-60"
                  />
                </div>

                {routingError && (
                  <p role="alert" className="text-xs font-medium text-red-600 dark:text-red-400">
                    {routingError}
                  </p>
                )}

                {!readOnly && (
                  <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                    <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 break-all">
                      Route preview: {gatewayBaseDraft.trim().replace(/\/+$/, '') || effectiveGatewayBase}{contextPathDraft} → {upstreamDraft}
                    </span>
                    <button
                      type="button"
                      onClick={handleSaveRouting}
                      className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors whitespace-nowrap"
                    >
                      <Save className="w-3.5 h-3.5" />
                      Save Routing
                    </button>
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-4">
                <div>
                  <h3 className="text-sm font-medium text-slate-900 dark:text-slate-100">
                    Virtual Hosts Routing
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Route tenant APIs by custom SNI hostname + path with Post-Quantum TLS certificates.
                  </p>
                </div>
                <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
                  {api.virtualHosts.map((vh, idx) => (
                    <div
                      key={`${vh.host}-${idx}`}
                      className="px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs"
                    >
                      <div className="font-mono text-slate-900 dark:text-slate-100">
                        https://{vh.host}
                        <span className="text-indigo-700 dark:text-indigo-400">{vh.path}</span>
                      </div>
                      <button
                        type="button"
                        onClick={() =>
                          onUpdateApi(api.id, (curr) => ({
                            ...curr,
                            virtualHosts: curr.virtualHosts.filter((_, i) => i !== idx),
                          }))
                        }
                        aria-label={`Remove virtual host ${vh.host}`}
                        className="text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  ))}
                </div>
                <form onSubmit={handleAddVirtualHost} className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
                  <input
                    type="text"
                    value={newVhostHost}
                    onChange={(e) => setNewVhostHost(e.target.value)}
                    placeholder="payments.partner.co.id"
                    aria-label="Virtual host domain"
                    className="sm:col-span-6 px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                  <input
                    type="text"
                    value={newVhostPath}
                    onChange={(e) => setNewVhostPath(e.target.value)}
                    placeholder="/v2"
                    aria-label="Virtual host path"
                    className="sm:col-span-3 px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                  <button
                    type="submit"
                    className="sm:col-span-3 px-3 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors"
                  >
                    Add Virtual Host
                  </button>
                </form>
              </div>
            )}

            {/* Protocol / Async Entrypoints Table (SSE, HTTP post, Websocket, gRPC) */}
            <div className="border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-300">
                      <th className="py-3 px-5">Entrypoint</th>
                      <th className="py-3 px-4">Mode</th>
                      <th className="py-3 px-4">Status</th>
                      <th className="py-3 px-4">Enable</th>
                      {!readOnly && <th className="py-3 px-5 text-right">Actions</th>}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {api.entrypoints.map((ep) => {
                      const isEditing = !readOnly && editingEntrypointId === ep.id;
                      return (
                        <React.Fragment key={ep.id}>
                          <tr className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                            <td className="py-3.5 px-5 font-medium text-slate-900 dark:text-slate-100">
                              {ep.name}
                            </td>
                            <td className="py-3.5 px-4 text-xs font-mono text-slate-600 dark:text-slate-400">
                              {ep.mode}
                            </td>
                            <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-400">
                              {ep.installed ? 'Installed' : 'Not installed'} · QoS {ep.qos}
                            </td>
                            <td className="py-3.5 px-4">
                              <button
                                type="button"
                                role="switch"
                                aria-checked={ep.enabled}
                                aria-label={`Toggle ${ep.name} entrypoint`}
                                disabled={readOnly}
                                onClick={() => handleToggleEntrypoint(ep.id)}
                                className={`relative inline-flex h-5 w-9 items-center rounded-full transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
                                  ep.enabled
                                    ? 'bg-indigo-600'
                                    : 'bg-slate-300 dark:bg-slate-700'
                                }`}
                              >
                                <span
                                  className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                                    ep.enabled ? 'translate-x-4.5' : 'translate-x-1'
                                  }`}
                                />
                              </button>
                            </td>
                            {!readOnly && (
                              <td className="py-3.5 px-5 text-right">
                                <div className="inline-flex items-center gap-2">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setEditingEntrypointId(isEditing ? null : ep.id)
                                    }
                                    aria-label={`Configure ${ep.name} entrypoint`}
                                    className="p-1.5 rounded-md text-slate-500 hover:text-indigo-600 dark:hover:text-indigo-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                                  >
                                    <Pencil className="w-4 h-4" />
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => handleDeleteEntrypoint(ep.id)}
                                    aria-label={`Delete ${ep.name} entrypoint`}
                                    className="p-1.5 rounded-md text-slate-500 hover:text-red-600 dark:hover:text-red-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                                  >
                                    <Trash2 className="w-4 h-4" />
                                  </button>
                                </div>
                              </td>
                            )}
                          </tr>
                          {isEditing && (
                            <tr className="bg-slate-50/80 dark:bg-slate-950/60">
                              <td colSpan={5} className="px-5 py-3.5">
                                <div className="flex flex-wrap items-center gap-4 text-xs">
                                  <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
                                    <span>QoS Delivery:</span>
                                    <select
                                      value={ep.qos}
                                      onChange={(e) =>
                                        onUpdateApi(api.id, (curr) => ({
                                          ...curr,
                                          entrypoints: curr.entrypoints.map((item) =>
                                            item.id === ep.id
                                              ? {
                                                  ...item,
                                                  qos: e.target.value as EntrypointConfig['qos'],
                                                }
                                              : item
                                          ),
                                        }))
                                      }
                                      className="px-2.5 py-1 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                                    >
                                      <option value="AUTO">AUTO</option>
                                      <option value="AT_LEAST_ONCE">AT_LEAST_ONCE</option>
                                      <option value="AT_MOST_ONCE">AT_MOST_ONCE</option>
                                    </select>
                                  </label>
                                  <label className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
                                    <span>Heartbeat (ms):</span>
                                    <input
                                      type="number"
                                      min={1000}
                                      max={120000}
                                      value={ep.heartbeatMs ?? 15000}
                                      onChange={(e) =>
                                        onUpdateApi(api.id, (curr) => ({
                                          ...curr,
                                          entrypoints: curr.entrypoints.map((item) =>
                                            item.id === ep.id
                                              ? { ...item, heartbeatMs: Number(e.target.value) || 15000 }
                                              : item
                                          ),
                                        }))
                                      }
                                      className="w-24 px-2 py-1 font-mono tabular-nums rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                                    />
                                  </label>
                                  <button
                                    type="button"
                                    onClick={() => setEditingEntrypointId(null)}
                                    className="ml-auto px-3 py-1 rounded-md bg-indigo-600 text-white font-medium"
                                  >
                                    Done
                                  </button>
                                </div>
                              </td>
                            </tr>
                          )}
                        </React.Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {/* Quick Add Missing Protocol Entrypoints */}
              {!readOnly && (
                <div className="px-5 py-3 bg-slate-50/70 dark:bg-slate-950/50 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-slate-500 dark:text-slate-400">Add protocol listener:</span>
                  {(
                    [
                      ['HTTP Proxy', 'Sync'],
                      ['SSE', 'Sub'],
                      ['HTTP post', 'Pub'],
                      ['Websocket', 'Pub/Sub'],
                      ['gRPC', 'Pub/Sub'],
                    ] as [EntrypointConfig['name'], EntrypointConfig['mode']][]
                  ).map(([name, mode]) => {
                    const exists = api.entrypoints.some((e) => e.name === name);
                    return (
                      <button
                        key={name}
                        type="button"
                        disabled={exists}
                        onClick={() => handleAddEntrypoint(name, mode)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 transition-colors"
                      >
                        <Plus className="w-3 h-3" />
                        {name} ({mode})
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </section>

          {/* Card 2: Subscription Entrypoints (Webhook / Webhook advanced) */}
          <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Subscription entrypoints
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                You can activate webhook and webhook advanced to allow your consumers to configure the Notify URL from the Developer&apos;s Portal platform.
              </p>
            </div>

            <div className="border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-300">
                    <th className="py-3 px-5">Type</th>
                    <th className="py-3 px-4">Plugin Status</th>
                    <th className="py-3 px-4">Signature Header</th>
                    <th className="py-3 px-5 text-right">Enable</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {api.subscriptionEntrypoints.map((sub) => (
                    <tr key={sub.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <td className="py-3.5 px-5 font-medium text-slate-900 dark:text-slate-100">
                        {sub.type}
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-400">
                        {sub.installed ? 'Installed' : 'Not installed (click toggle to install)'}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs text-slate-600 dark:text-slate-400">
                        {sub.callbackHeader}
                      </td>
                      <td className="py-3.5 px-5 text-right">
                        <button
                          type="button"
                          role="switch"
                          aria-checked={sub.enabled}
                          aria-label={`Toggle ${sub.type} subscription entrypoint`}
                          disabled={readOnly}
                          onClick={() => handleToggleSubEntrypoint(sub.id)}
                          className={`relative inline-flex h-5 w-9 items-center rounded-full transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
                            sub.enabled
                              ? 'bg-indigo-600'
                              : 'bg-slate-300 dark:bg-slate-700'
                          }`}
                        >
                          <span
                            className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                              sub.enabled ? 'translate-x-4.5' : 'translate-x-1'
                            }`}
                          />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Card 3: Dead Letter Queue (Enterprise Feature) */}
          <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-2.5">
                  <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                    Dead Letter
                  </h2>
                  <span className="inline-flex items-center gap-1 text-xs font-medium text-indigo-700 dark:text-indigo-300">
                    <Sparkles className="w-3.5 h-3.5" />
                    Enterprise feature
                  </span>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  Forward failed Webhook, SSE, or async event deliveries to a fallback queue after retries are exhausted.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={api.deadLetter.enabled}
                aria-label="Enable Dead Letter Queue"
                disabled={readOnly}
                onClick={() =>
                  !readOnly &&
                  onUpdateApi(
                    api.id,
                    (curr) => ({
                      ...curr,
                      deadLetter: { ...curr.deadLetter, enabled: !curr.deadLetter.enabled },
                    }),
                    `${api.deadLetter.enabled ? 'Disabled' : 'Enabled'} Dead Letter Queue on ${api.name}`
                  )
                }
                className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
                  api.deadLetter.enabled ? 'bg-indigo-600' : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                    api.deadLetter.enabled ? 'translate-x-6' : 'translate-x-1'
                  }`}
                />
              </button>
            </div>

            {api.deadLetter.enabled && (
              <div className="grid grid-cols-1 md:grid-cols-12 gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
                <div className="md:col-span-6">
                  <label htmlFor="dlq-target" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Dead Letter Broker / Topic URI
                  </label>
                  <input
                    id="dlq-target"
                    type="text"
                    value={api.deadLetter.targetEndpoint}
                    onChange={(e) =>
                      onUpdateApi(api.id, (curr) => ({
                        ...curr,
                        deadLetter: { ...curr.deadLetter, targetEndpoint: e.target.value },
                      }))
                    }
                    className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div className="md:col-span-3">
                  <label htmlFor="dlq-retries" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Max Retries
                  </label>
                  <input
                    id="dlq-retries"
                    type="number"
                    min={1}
                    max={10}
                    value={api.deadLetter.maxRetries}
                    onChange={(e) =>
                      onUpdateApi(api.id, (curr) => ({
                        ...curr,
                        deadLetter: {
                          ...curr.deadLetter,
                          maxRetries: Math.max(1, Math.min(10, Number(e.target.value) || 3)),
                        },
                      }))
                    }
                    className="w-full px-3 py-2 text-xs font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div className="md:col-span-3">
                  <label htmlFor="dlq-backoff" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Base Backoff (ms)
                  </label>
                  <input
                    id="dlq-backoff"
                    type="number"
                    min={100}
                    max={30000}
                    step={100}
                    value={api.deadLetter.backoffMs}
                    onChange={(e) =>
                      onUpdateApi(api.id, (curr) => ({
                        ...curr,
                        deadLetter: {
                          ...curr.deadLetter,
                          backoffMs: Math.max(100, Number(e.target.value) || 1000),
                        },
                      }))
                    }
                    className="w-full px-3 py-2 text-xs font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <p className="md:col-span-12 text-xs font-mono text-slate-500 dark:text-slate-400">
                  Exponential retry schedule:{' '}
                  {Array.from({ length: Math.min(5, api.deadLetter.maxRetries) })
                    .map((_, i) => `#${i + 1}: ${computeDlqBackoffMs(api.deadLetter.backoffMs, i + 1)}ms`)
                    .join(' -> ')}
                </p>
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB 2: CORS */}
      {subTab === 'cors' && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Cross-Origin Resource Sharing (CORS)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Checked automatically by the gateway before forwarding browser requests to your backend.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={api.cors.enabled}
              aria-label="Enable CORS"
              disabled={readOnly}
              onClick={() =>
                !readOnly &&
                onUpdateApi(
                  api.id,
                  (curr) => ({ ...curr, cors: { ...curr.cors, enabled: !curr.cors.enabled } }),
                  `Toggled CORS on ${api.name}`
                )
              }
              className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
                api.cors.enabled ? 'bg-indigo-600' : 'bg-slate-300 dark:bg-slate-700'
              }`}
            >
              <span
                className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                  api.cors.enabled ? 'translate-x-6' : 'translate-x-1'
                }`}
              />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="cors-origins" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Access-Control-Allow-Origin (comma-separated)
              </label>
              <input
                id="cors-origins"
                type="text"
                value={api.cors.allowOrigin}
                onChange={(e) =>
                  onUpdateApi(api.id, (curr) => ({
                    ...curr,
                    cors: { ...curr.cors, allowOrigin: e.target.value },
                  }))
                }
                className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="cors-headers" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Access-Control-Allow-Headers
              </label>
              <input
                id="cors-headers"
                type="text"
                value={api.cors.allowHeaders}
                onChange={(e) =>
                  onUpdateApi(api.id, (curr) => ({
                    ...curr,
                    cors: { ...curr.cors, allowHeaders: e.target.value },
                  }))
                }
                className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-6">
            <div className="space-y-1.5">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Access-Control-Allow-Methods
              </span>
              <div className="flex flex-wrap items-center gap-3">
                {ALL_METHODS.map((m) => {
                  const checked = api.cors.allowMethods.includes(m);
                  return (
                    <label key={m} className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-700 dark:text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() =>
                          onUpdateApi(api.id, (curr) => ({
                            ...curr,
                            cors: {
                              ...curr.cors,
                              allowMethods: checked
                                ? curr.cors.allowMethods.filter((x) => x !== m)
                                : [...curr.cors.allowMethods, m],
                            },
                          }))
                        }
                        className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-600"
                      />
                      {m}
                    </label>
                  );
                })}
              </div>
            </div>

            <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 cursor-pointer pt-4">
              <input
                type="checkbox"
                checked={api.cors.allowCredentials}
                onChange={(e) =>
                  onUpdateApi(api.id, (curr) => ({
                    ...curr,
                    cors: { ...curr.cors, allowCredentials: e.target.checked },
                  }))
                }
                className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-600"
              />
              Allow Credentials (blocks wildcard *)
            </label>
          </div>

          {/* Live Preflight Origin Tester */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
            <label htmlFor="cors-origin-tester" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Test Preflight Origin Header
            </label>
            <input
              id="cors-origin-tester"
              type="text"
              value={testCorsOrigin}
              onChange={(e) => setTestCorsOrigin(e.target.value)}
              className="w-full max-w-md px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <pre className="p-3 text-xs font-mono rounded-lg bg-slate-950 text-slate-100 overflow-x-auto">
              {Object.keys(corsTestResult).length > 0
                ? JSON.stringify(corsTestResult, null, 2)
                : '// Origin rejected by Pingora CORS filter (no Allow-Origin header emitted)'}
            </pre>
          </div>
        </section>
      )}

      {/* TAB 3: DEPLOYMENTS & SHARDING TAGS */}
      {subTab === 'deployments' && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Deployment Regions &amp; Routing Tags
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Assign tags to control which gateway regions serve this API.
              </p>
            </div>
            {!readOnly && (
              <button
                type="button"
                onClick={() => {
                  onDeployApi(api.id);
                  setDeployFeedback(`Published latest configuration for "${api.name}" to gateway nodes.`);
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors whitespace-nowrap"
              >
                <Rocket className="w-3.5 h-3.5" />
                Deploy API
              </button>
            )}
          </div>

          {deployFeedback && (
            <div className="flex items-center gap-2 text-xs text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-900 rounded-lg p-3">
              <Check className="w-4 h-4 shrink-0" />
              <span>{deployFeedback}</span>
            </div>
          )}

          <div className="space-y-3">
            <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Active Sharding Tags
            </p>
            <div className="flex flex-wrap items-center gap-2">
              {api.shardingTags.map((tag) => (
                <button
                  key={tag}
                  type="button"
                  disabled={readOnly}
                  onClick={() =>
                    !readOnly &&
                    onUpdateApi(api.id, (curr) => ({
                      ...curr,
                      shardingTags: curr.shardingTags.filter((t) => t !== tag),
                    }))
                  }
                  aria-label={`Remove sharding tag ${tag}`}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-800 dark:text-slate-200 hover:border-red-400 disabled:hover:border-slate-300 disabled:cursor-default"
                >
                  {tag}
                  {!readOnly && <span className="text-slate-400">×</span>}
                </button>
              ))}
            </div>
            {!readOnly && (
              <form onSubmit={handleAddShardingTag} className="flex gap-2 max-w-md">
                <input
                  type="text"
                  value={newTag}
                  onChange={(e) => setNewTag(e.target.value)}
                  placeholder="e.g. dmz-jakarta, pqc-strict"
                  aria-label="New sharding tag"
                  className="flex-1 px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
                <button
                  type="submit"
                  className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  Add Tag
                </button>
              </form>
            )}
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800">
              <p className="font-medium text-slate-900 dark:text-slate-100">Edge Region ap-southeast-1</p>
              <p className="text-slate-500 dark:text-slate-400 mt-1 font-mono">
                Pingora 0.4 · ArcSwap Synced
              </p>
            </div>
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800">
              <p className="font-medium text-slate-900 dark:text-slate-100">Quantum-Safe Handshake</p>
              <p className="text-emerald-700 dark:text-emerald-400 mt-1 font-mono flex items-center gap-1">
                <ShieldCheck className="w-3.5 h-3.5" />
                {api.pqcCipherSuite}
              </p>
            </div>
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800">
              <p className="font-medium text-slate-900 dark:text-slate-100">Container Artifact</p>
              <p className="text-slate-500 dark:text-slate-400 mt-1 font-mono">
                ghcr.io/org/aegisgate-gateway:latest
              </p>
            </div>
          </div>
        </section>
      )}

      {/* TAB 4: RESPONSE TEMPLATES */}
      {subTab === 'response_templates' && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Gateway Response Templates
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Customize error payloads emitted by Pingora filters (Rate Limit 429, OAuth2 401, PQC Upgrade 426).
              </p>
            </div>
            {!readOnly && (
              <form onSubmit={handleAddResponseTemplate} className="flex gap-2">
                <input
                  type="text"
                  value={newTemplateKey}
                  onChange={(e) => setNewTemplateKey(e.target.value)}
                  placeholder="CUSTOM_ERROR_KEY"
                  aria-label="New response template key"
                  className="px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
                <button
                  type="submit"
                  className="px-3 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 whitespace-nowrap"
                >
                  Add Template
                </button>
              </form>
            )}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-4 divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
              {api.responseTemplates.map((tpl) => (
                <button
                  key={tpl.id}
                  type="button"
                  onClick={() => setSelectedTemplateId(tpl.id)}
                  className={`w-full text-left px-4 py-3 text-xs transition-colors flex items-center justify-between gap-2 ${
                    selectedTemplate?.id === tpl.id
                      ? 'bg-indigo-50 dark:bg-indigo-950/40 text-indigo-800 dark:text-indigo-200 font-semibold'
                      : 'text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                  }`}
                >
                  <span className="font-mono truncate">{tpl.key}</span>
                  <span className="font-mono tabular-nums text-slate-500 shrink-0">
                    HTTP {tpl.statusCode}
                  </span>
                </button>
              ))}
            </div>

            {selectedTemplate && (
              <div className="lg:col-span-8 space-y-3">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label htmlFor="tpl-status" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      HTTP Status Code
                    </label>
                    <input
                      id="tpl-status"
                      type="number"
                      min={200}
                      max={599}
                      disabled={readOnly}
                      value={selectedTemplate.statusCode}
                      onChange={(e) =>
                        !readOnly &&
                        onUpdateApi(api.id, (curr) => ({
                          ...curr,
                          responseTemplates: curr.responseTemplates.map((t) =>
                            t.id === selectedTemplate.id
                              ? { ...t, statusCode: Number(e.target.value) || 400 }
                              : t
                          ),
                        }))
                      }
                      className="w-full px-3 py-2 text-xs font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-60"
                    />
                  </div>
                  <div>
                    <label htmlFor="tpl-ct" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Content-Type
                    </label>
                    <input
                      id="tpl-ct"
                      type="text"
                      disabled={readOnly}
                      value={selectedTemplate.contentType}
                      onChange={(e) =>
                        !readOnly &&
                        onUpdateApi(api.id, (curr) => ({
                          ...curr,
                          responseTemplates: curr.responseTemplates.map((t) =>
                            t.id === selectedTemplate.id
                              ? { ...t, contentType: e.target.value }
                              : t
                          ),
                        }))
                      }
                      className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-60"
                    />
                  </div>
                </div>
                <div>
                  <label htmlFor="tpl-body" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Response Body Template
                  </label>
                  <textarea
                    id="tpl-body"
                    rows={7}
                    disabled={readOnly}
                    value={selectedTemplate.body}
                    onChange={(e) =>
                      !readOnly &&
                      onUpdateApi(api.id, (curr) => ({
                        ...curr,
                        responseTemplates: curr.responseTemplates.map((t) =>
                          t.id === selectedTemplate.id ? { ...t, body: e.target.value } : t
                        ),
                      }))
                    }
                    className="w-full p-3 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-950 text-slate-100 disabled:opacity-70"
                  />
                </div>
              </div>
            )}
          </div>
        </section>
      )}
      {subTab === 'hardening' && (
        <ProductionBaselineSection
          api={api}
          actorEmail={actorEmail}
          readOnly={readOnly}
          onUpdateApi={onUpdateApi}
        />
      )}
    </div>
  );
};
