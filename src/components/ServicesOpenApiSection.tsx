import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  BookOpen,
  Check,
  Code2,
  FileJson,
  Layers,
  Search,
  SlidersHorizontal,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react';
import { createDefaultGraviteeApiFields, OPENAPI_SAMPLE_TEMPLATES } from '../data/seedData';
import {
  ConverterMode,
  EnvironmentId,
  GatewayService,
  LoadBalancerAlgo,
  Tenant,
  UserRole,
} from '../types/gateway';
import {
  generateFlowsFromOpenApi,
  MANUAL_CANVAS_PRESETS,
  parseManualCanvasJson,
} from '../utils/canvasGenerator';
import { parseOpenApiJson } from '../utils/openapiParser';
import { RequestFlowDiagram } from './RequestFlowDiagram';

interface ServicesOpenApiSectionProps {
  role: UserRole;
  environment?: EnvironmentId;
  tenants: Tenant[];
  activeTenantId: string;
  services: GatewayService[];
  onRegisterService: (service: GatewayService) => void;
  onRegisterAndOpenCanvas?: (service: GatewayService) => void;
  onToggleServiceStatus: (serviceId: string) => void;
  onDeleteService: (serviceId: string) => void;
  onOpenDocsForService: (tenantId: string, serviceId: string) => void;
  onSelectApiForConfig?: (serviceId: string) => void;
}

export const ServicesOpenApiSection: React.FC<ServicesOpenApiSectionProps> = ({
  role,
  environment = 'prod',
  tenants,
  activeTenantId,
  services,
  onRegisterService,
  onRegisterAndOpenCanvas,
  onToggleServiceStatus,
  onDeleteService,
  onOpenDocsForService,
  onSelectApiForConfig,
}) => {
  const [builderTab, setBuilderTab] = useState<'openapi' | 'manual'>('openapi');
  const [targetTenantId, setTargetTenantId] = useState(
    activeTenantId && activeTenantId !== 'all' ? activeTenantId : ''
  );
  const [rawJson, setRawJson] = useState('');
  const [manualJson, setManualJson] = useState(MANUAL_CANVAS_PRESETS[0].json);
  const [rateLimitRpm, setRateLimitRpm] = useState(300);
  const [lbAlgo, setLbAlgo] = useState<LoadBalancerAlgo>('round_robin');
  const [converterMode, setConverterMode] = useState<ConverterMode>('passthrough');
  const [meshMtls, setMeshMtls] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [deployMessage, setDeployMessage] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (activeTenantId && activeTenantId !== 'all') {
      setTargetTenantId(activeTenantId);
    } else if (!tenants.some((t) => t.id === targetTenantId)) {
      setTargetTenantId(tenants[0]?.id || '');
    }
  }, [activeTenantId, tenants, targetTenantId]);

  const isAdmin = role === 'admin';
  const effectiveTenantId =
    (targetTenantId && targetTenantId !== 'all' && tenants.some((t) => t.id === targetTenantId)
      ? targetTenantId
      : activeTenantId && activeTenantId !== 'all' && tenants.some((t) => t.id === activeTenantId)
        ? activeTenantId
        : tenants[0]?.id) || '';
  const effectiveTenant = tenants.find((t) => t.id === effectiveTenantId) || tenants[0];

  const parsedResult = useMemo(() => {
    if (!rawJson.trim()) return null;
    return parseOpenApiJson(rawJson, effectiveTenant?.slug || 'tenant');
  }, [rawJson, effectiveTenant?.slug]);

  const previewOpenApiFlows = useMemo(() => {
    if (!parsedResult || !parsedResult.ok) return [];
    const safeRpm = Math.max(1, Number(rateLimitRpm) || 300);
    return generateFlowsFromOpenApi(parsedResult.data, safeRpm, converterMode, 'plan_preview');
  }, [parsedResult, rateLimitRpm, converterMode]);

  const manualParsed = useMemo(() => {
    if (!manualJson.trim() || !effectiveTenant) return null;
    return parseManualCanvasJson(manualJson, effectiveTenant, environment);
  }, [manualJson, effectiveTenant, environment]);

  const previewOpenApiService = useMemo<GatewayService | null>(() => {
    if (!parsedResult || !parsedResult.ok || !effectiveTenant) return null;
    const { data } = parsedResult;
    const safeRpm = Math.max(1, Number(rateLimitRpm) || 300);
    const host = data.upstreamBaseUrl.replace(/^https?:\/\//, '').split('/')[0] || 'backend.internal';
    const graviteeDefaults = createDefaultGraviteeApiFields(
      effectiveTenant.slug,
      data.slug,
      safeRpm,
      data.oauthDetected,
      data.routes.map((r) => r.upstreamPath)
    );
    return {
      ...graviteeDefaults,
      id: `preview_${data.slug}`,
      tenantId: effectiveTenant.id,
      ownerUid: 'preview_user',
      environment,
      name: data.name,
      slug: data.slug,
      version: data.version,
      description: data.description,
      upstreamBaseUrl: data.upstreamBaseUrl,
      status: 'active',
      loadBalancerAlgo: lbAlgo,
      rateLimitRpm: safeRpm,
      rateLimitBurst: Math.max(5, Math.round(safeRpm * 0.25)),
      converterMode,
      meshMtlsEnabled: meshMtls,
      oauthRequired: data.oauthDetected,
      pqcCipherSuite:
        effectiveTenant.pqcProfile === 'strict_mlkem1024'
          ? 'TLSv1.3 / ML-KEM-1024 + ML-DSA-87'
          : 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65',
      canaryWeightPercent: 0,
      policyFlows: previewOpenApiFlows,
      upstreamNodes: [
        {
          id: `preview_${data.slug}_n1`,
          host,
          port: 8443,
          weight: 3,
          activeConnections: 6,
          healthy: true,
          region: 'ap-southeast-1a',
          spiffeId: `spiffe://aegisgate.mesh/ns/${effectiveTenant.slug}/sa/${data.slug}`,
        },
      ],
      routes: data.routes,
      createdAtIso: new Date().toISOString(),
    };
  }, [
    parsedResult,
    effectiveTenant,
    rateLimitRpm,
    environment,
    lbAlgo,
    converterMode,
    meshMtls,
    previewOpenApiFlows,
  ]);

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.json')) {
      setUploadError('Please upload a valid .json OpenAPI 3.x or Swagger 2.0 specification file.');
      return;
    }
    setUploadError(null);
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setRawJson(reader.result);
      }
    };
    reader.onerror = () => setUploadError('Unable to read the selected file.');
    reader.readAsText(file);
  };

  const handleDeployOpenApi = () => {
    if (!parsedResult || !parsedResult.ok || !effectiveTenant) {
      setUploadError('Upload or paste a valid OpenAPI JSON specification before deploying.');
      return;
    }
    const { data } = parsedResult;
    const host = data.upstreamBaseUrl.replace(/^https?:\/\//, '').split('/')[0] || 'backend.internal';
    const serviceId = `svc_${data.slug.replace(/-/g, '_')}_${Date.now().toString(36).slice(-4)}`;

    const safeRpm = Math.max(1, Number(rateLimitRpm) || 300);
    const graviteeDefaults = createDefaultGraviteeApiFields(
      effectiveTenant.slug,
      data.slug,
      safeRpm,
      data.oauthDetected,
      data.routes.map((r) => r.upstreamPath)
    );

    const autoGeneratedFlows = generateFlowsFromOpenApi(
      data,
      safeRpm,
      converterMode,
      graviteeDefaults.plans[0]?.id || `plan_${data.slug}_default`
    );

    const newService: GatewayService = {
      ...graviteeDefaults,
      id: serviceId,
      tenantId: effectiveTenant.id,
      ownerUid: 'current_user',
      environment,
      name: data.name,
      slug: data.slug,
      version: data.version,
      description: data.description,
      upstreamBaseUrl: data.upstreamBaseUrl,
      status: 'active',
      loadBalancerAlgo: lbAlgo,
      rateLimitRpm: safeRpm,
      rateLimitBurst: Math.max(5, Math.round(safeRpm * 0.25)),
      converterMode,
      meshMtlsEnabled: meshMtls,
      oauthRequired: data.oauthDetected,
      pqcCipherSuite:
        effectiveTenant.pqcProfile === 'strict_mlkem1024'
          ? 'TLSv1.3 / ML-KEM-1024 + ML-DSA-87'
          : 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65',
      canaryWeightPercent: 0,
      policyFlows: autoGeneratedFlows,
      upstreamNodes: [
        {
          id: `${serviceId}_n1`,
          host,
          port: 8443,
          weight: 3,
          activeConnections: 6,
          healthy: true,
          region: 'ap-southeast-1a',
          spiffeId: `spiffe://aegisgate.mesh/ns/${effectiveTenant.slug}/sa/${data.slug}`,
        },
        {
          id: `${serviceId}_n2`,
          host: `${host.split('.')[0]}-replica.${host.split('.').slice(1).join('.') || 'internal'}`,
          port: 8443,
          weight: 3,
          activeConnections: 4,
          healthy: true,
          region: 'ap-southeast-1b',
          spiffeId: `spiffe://aegisgate.mesh/ns/${effectiveTenant.slug}/sa/${data.slug}`,
        },
      ],
      routes: data.routes,
      createdAtIso: new Date().toISOString(),
    };

    if (onRegisterAndOpenCanvas) {
      onRegisterAndOpenCanvas(newService);
    } else {
      onRegisterService(newService);
    }
    setDeployMessage(
      `Auto-generated ${autoGeneratedFlows.length} Policy Studio flows and ${data.routes.length} routes for "${data.name}".`
    );
    setRawJson('');
    setUploadError(null);
  };

  const handleDeployManualCanvas = () => {
    if (!manualParsed || !manualParsed.ok) {
      setUploadError(manualParsed && !manualParsed.ok ? manualParsed.error : 'Provide a valid Manual JSON blueprint.');
      return;
    }
    setUploadError(null);
    if (onRegisterAndOpenCanvas) {
      onRegisterAndOpenCanvas(manualParsed.service);
    } else {
      onRegisterService(manualParsed.service);
    }
    setDeployMessage(
      `Auto-generated "${manualParsed.service.name}" with ${manualParsed.service.policyFlows.length} Policy Studio canvas flows.`
    );
  };

  const visibleServices = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return services;
    return services.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.slug.toLowerCase().includes(q) ||
        s.upstreamBaseUrl.toLowerCase().includes(q)
    );
  }, [services, searchQuery]);

  const tenantMap = useMemo(() => new Map(tenants.map((t) => [t.id, t])), [tenants]);

  return (
    <div className="space-y-8">
      {/* Dual-Mode Auto-Canvas Builder (Admin Only) */}
      {isAdmin && (
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 pt-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-end justify-between gap-4">
          <div className="space-y-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Auto-Generate Policy Studio Canvas
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Upload backend <code className="font-mono">openapi.json</code> or edit a Manual JSON blueprint with Sample JSON presets — Arahint Gateway auto-generates the visual Canvas so you can drag, configure, and test policies immediately.
              </p>
            </div>

            <div className="flex items-center gap-5" role="tablist" aria-label="Auto-Canvas source mode">
              <button
                type="button"
                role="tab"
                aria-selected={builderTab === 'openapi'}
                onClick={() => {
                  setBuilderTab('openapi');
                  setUploadError(null);
                }}
                className={`pb-3 text-xs font-semibold border-b-2 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap ${
                  builderTab === 'openapi'
                    ? 'border-indigo-600 text-indigo-700 dark:text-indigo-300'
                    : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <FileJson className="w-3.5 h-3.5" />
                Upload openapi.json
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={builderTab === 'manual'}
                onClick={() => {
                  setBuilderTab('manual');
                  setUploadError(null);
                }}
                className={`pb-3 text-xs font-semibold border-b-2 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap ${
                  builderTab === 'manual'
                    ? 'border-indigo-600 text-indigo-700 dark:text-indigo-300'
                    : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <Code2 className="w-3.5 h-3.5" />
                Manual JSON + Sample Presets
              </button>
            </div>
          </div>

          {role === 'admin' && (
            <div className="pb-3 flex items-center gap-2">
              <label htmlFor="builder-tenant" className="text-xs font-medium text-slate-600 dark:text-slate-400">
                Tenant:
              </label>
              <select
                id="builder-tenant"
                value={effectiveTenantId}
                onChange={(e) => setTargetTenantId(e.target.value)}
                className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              >
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} (/t/{t.slug})
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        {/* === TAB 1: UPLOAD OPENAPI.JSON -> AUTO-GENERATE CANVAS === */}
        {builderTab === 'openapi' && (
          <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-6 space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                {OPENAPI_SAMPLE_TEMPLATES.map((tpl) => (
                  <button
                    key={tpl.id}
                    type="button"
                    onClick={() => {
                      setRawJson(tpl.specJson);
                      setUploadError(null);
                      setDeployMessage(null);
                    }}
                    className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                  >
                    Load {tpl.label}
                  </button>
                ))}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label htmlFor="openapi-rpm" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Rate Limit (RPM)
                  </label>
                  <input
                    id="openapi-rpm"
                    type="number"
                    min={1}
                    max={100000}
                    value={rateLimitRpm}
                    onChange={(e) => setRateLimitRpm(Number(e.target.value))}
                    className="w-full px-3 py-2 text-xs font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label htmlFor="openapi-lb" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Load Balancer
                  </label>
                  <select
                    id="openapi-lb"
                    value={lbAlgo}
                    onChange={(e) => setLbAlgo(e.target.value as LoadBalancerAlgo)}
                    className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value="round_robin">Round Robin</option>
                    <option value="least_conn">Least Connections</option>
                    <option value="weighted">Weighted Pool</option>
                    <option value="ketama_hash">Ketama Hash</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="openapi-conv" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Default Converter
                  </label>
                  <select
                    id="openapi-conv"
                    value={converterMode}
                    onChange={(e) => setConverterMode(e.target.value as ConverterMode)}
                    className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value="passthrough">Auto JSON↔XML (Accept)</option>
                    <option value="json_to_xml">JSON to XML</option>
                    <option value="xml_to_json">XML to JSON</option>
                    <option value="grpc_transcode">Protobuf / gRPC to JSON</option>
                    <option value="envelope_wrap">Assign Content Envelope</option>
                  </select>
                </div>
              </div>

              <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={meshMtls}
                  onChange={(e) => setMeshMtls(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700 text-indigo-600 focus:ring-indigo-600"
                />
                Enforce Quantum-Safe Backend Encryption (mTLS)
              </label>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label htmlFor="openapi-json-input" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    OpenAPI 3.x / Swagger 2.0 JSON
                  </label>
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-indigo-700 dark:text-indigo-400 hover:underline"
                  >
                    <Upload className="w-3.5 h-3.5" />
                    Upload openapi.json file
                  </button>
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".json,application/json"
                    onChange={handleFileUpload}
                    className="hidden"
                    aria-label="Upload OpenAPI JSON file"
                  />
                </div>
                <textarea
                  id="openapi-json-input"
                  rows={8}
                  value={rawJson}
                  onChange={(e) => {
                    setRawJson(e.target.value);
                    setUploadError(null);
                  }}
                  placeholder='Paste your OpenAPI 3.x / Swagger 2.0 JSON specification here or upload a .json file...'
                  className="w-full p-3 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-600"
                />
              </div>

              {uploadError && <p className="text-xs text-red-600 dark:text-red-400">{uploadError}</p>}
              {deployMessage && (
                <div className="flex items-start gap-2 text-xs text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-900 rounded-lg p-3">
                  <Check className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{deployMessage}</span>
                </div>
              )}
            </div>

            {/* Right: Live Auto-Mapped Routes + Auto-Generated Canvas Flows Preview */}
            <div className="lg:col-span-6 flex flex-col justify-between border border-slate-200 dark:border-slate-800 rounded-xl p-5 bg-slate-50/70 dark:bg-slate-950/40">
              {!parsedResult ? (
                <div className="flex-1 flex flex-col items-center justify-center text-center py-10 px-4">
                  <FileJson className="w-8 h-8 text-slate-400 mb-3" />
                  <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                    Upload openapi.json to auto-generate Canvas
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-sm">
                    Arahint Gateway extracts OpenAPI paths, tags, and OAuth2 scopes into ready-to-edit Gravitee Policy Studio flows, Format Converters, and Developer Docs.
                  </p>
                </div>
              ) : !parsedResult.ok ? (
                <div className="flex-1 flex flex-col items-center justify-center text-center py-10 px-4">
                  <p className="text-sm font-medium text-red-600 dark:text-red-400">OpenAPI Validation Error</p>
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1.5 max-w-md">{parsedResult.error}</p>
                </div>
              ) : (
                <div className="space-y-4">
                  <div>
                    <div className="flex items-baseline justify-between gap-2">
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {parsedResult.data.name}
                      </h3>
                      <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                        v{parsedResult.data.version}
                      </span>
                    </div>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                      Upstream: <span className="font-mono text-slate-700 dark:text-slate-300">{parsedResult.data.upstreamBaseUrl}</span>
                      {' · '}
                      Auth: {parsedResult.data.oauthDetected ? 'OAuth2 detected' : 'JWT / Keyless'}
                    </p>
                  </div>

                  {/* Preview of Auto-Generated Canvas Flows */}
                  <div className="space-y-1.5">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-indigo-700 dark:text-indigo-400 flex items-center gap-1.5">
                      <Layers className="w-3.5 h-3.5" />
                      Auto-Generated Canvas Flows ({previewOpenApiFlows.length})
                    </p>
                    <div className="space-y-1.5 max-h-36 overflow-y-auto">
                      {previewOpenApiFlows.map((fl) => (
                        <div
                          key={fl.id}
                          className="px-3 py-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 text-xs"
                        >
                          <div className="min-w-0">
                            <span className="font-semibold text-slate-900 dark:text-slate-100">{fl.name}</span>
                            <span className="ml-2 font-mono text-[11px] text-slate-500">{fl.path}</span>
                          </div>
                          <span className="text-[11px] font-mono text-indigo-700 dark:text-indigo-300 shrink-0">
                            {fl.policies.length} policies
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="divide-y divide-slate-200 dark:divide-slate-800 border-t border-b border-slate-200 dark:border-slate-800 max-h-40 overflow-y-auto">
                    {parsedResult.data.routes.map((rt) => (
                      <div key={rt.id} className="py-2 flex items-center justify-between gap-3 text-xs">
                        <div className="min-w-0">
                          <span className="font-mono font-semibold text-indigo-700 dark:text-indigo-400 mr-2">
                            {rt.method}
                          </span>
                          <span className="font-mono text-slate-800 dark:text-slate-200 break-all">
                            {rt.gatewayPath}
                          </span>
                        </div>
                        <span className="text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
                          {rt.scopes.length > 0 ? rt.scopes.join(', ') : 'open'}
                        </span>
                      </div>
                    ))}
                  </div>

                  <div className="flex items-center justify-between pt-1">
                    <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                      {parsedResult.data.routes.length} routes · {previewOpenApiFlows.length} canvas flows ready
                    </span>
                    <button
                      type="button"
                      onClick={handleDeployOpenApi}
                      className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors whitespace-nowrap"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      Deploy &amp; Open Canvas
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* === TAB 2: MANUAL JSON + SAMPLE JSON PRESETS -> AUTO-GENERATE CANVAS === */}
        {builderTab === 'manual' && (
          <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 space-y-4">
              <div>
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                  Select a Sample JSON Blueprint (auto-generates Flows, Converters &amp; Security Plan):
                </p>
                <div className="flex flex-wrap gap-2">
                  {MANUAL_CANVAS_PRESETS.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => {
                        setManualJson(preset.json);
                        setUploadError(null);
                      }}
                      className="px-3 py-1.5 text-xs font-medium rounded-lg border border-indigo-200 dark:border-indigo-800 bg-indigo-50/60 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 hover:bg-indigo-100 dark:hover:bg-indigo-900/50 transition-colors text-left"
                    >
                      {preset.label}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label
                  htmlFor="manual-canvas-json"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Manual API Configuration JSON (Editable)
                </label>
                <textarea
                  id="manual-canvas-json"
                  rows={14}
                  value={manualJson}
                  onChange={(e) => {
                    setManualJson(e.target.value);
                    setUploadError(null);
                  }}
                  className="w-full p-3 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-indigo-600"
                />
              </div>

              {uploadError && <p className="text-xs text-red-600 dark:text-red-400">{uploadError}</p>}
            </div>

            <div className="lg:col-span-5 flex flex-col justify-between border border-slate-200 dark:border-slate-800 rounded-xl p-5 bg-slate-50/70 dark:bg-slate-950/40">
              {!manualParsed ? (
                <div className="flex-1 flex flex-col items-center justify-center text-center py-10 px-4">
                  <Code2 className="w-8 h-8 text-slate-400 mb-3" />
                  <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                    Paste or select a Sample JSON
                  </p>
                </div>
              ) : !manualParsed.ok ? (
                <div className="flex-1 flex flex-col items-center justify-center text-center py-10 px-4">
                  <p className="text-sm font-medium text-red-600 dark:text-red-400">Manual JSON Error</p>
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1.5">{manualParsed.error}</p>
                </div>
              ) : (
                <div className="space-y-4">
                  <div>
                    <div className="flex items-baseline justify-between gap-2">
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {manualParsed.service.name}
                      </h3>
                      <span className="text-xs font-mono text-indigo-700 dark:text-indigo-400">
                        v{manualParsed.service.version}
                      </span>
                    </div>
                    <p className="text-xs font-mono text-slate-500 dark:text-slate-400 mt-1 break-all">
                      {manualParsed.service.contextPath} → {manualParsed.service.upstreamBaseUrl}
                    </p>
                    <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                      Plan: <strong>{manualParsed.service.plans[0]?.securityType}</strong> · {manualParsed.service.rateLimitRpm} rpm · LB: {manualParsed.service.loadBalancerAlgo}
                    </p>
                  </div>

                  <div className="space-y-2">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-indigo-700 dark:text-indigo-400">
                      Canvas Pipeline Preview ({manualParsed.service.policyFlows.length} flow{manualParsed.service.policyFlows.length === 1 ? '' : 's'})
                    </p>
                    {manualParsed.service.policyFlows.map((fl) => (
                      <div
                        key={fl.id}
                        className="p-3 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2"
                      >
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="font-semibold text-slate-900 dark:text-slate-100">{fl.name}</span>
                          <span className="font-mono text-[11px] text-slate-500">{fl.path}</span>
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {fl.policies.map((p) => (
                            <span
                              key={p.id}
                              className="text-[10px] font-mono px-2 py-0.5 rounded bg-indigo-50 dark:bg-indigo-950/60 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800"
                            >
                              {p.phase}: {p.name}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>

                  <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-slate-800">
                    <span className="text-xs text-slate-500 dark:text-slate-400">
                      {manualParsed.service.routes.length} endpoint(s) mapped
                    </span>
                    <button
                      type="button"
                      onClick={handleDeployManualCanvas}
                      className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors whitespace-nowrap"
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      Generate &amp; Open Canvas
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </section>
      )}

      {/* Live Animated Request Data Flow Diagram (Admin preview only) */}
      {isAdmin && builderTab === 'openapi' && previewOpenApiService && (
        <RequestFlowDiagram
          api={previewOpenApiService}
          autoPlay
          bannerTitle="OpenAPI Import Ready — Animated Request Data Flow Simulation"
          bannerSubtitle="Preview live packet flow across PQC TLS, Auth Guard, Host Redis Rate Limit, Policy Canvas, Load Balancer, and Backend Upstream before or after deploying."
        />
      )}

      {isAdmin && builderTab === 'manual' && manualParsed?.ok && (
        <RequestFlowDiagram
          api={manualParsed.service}
          autoPlay
          bannerTitle="Manual JSON Blueprint — Animated Request Data Flow Simulation"
          bannerSubtitle="Live packet simulation matching the endpoints, authentication plan, rate limit, and converters in your JSON blueprint."
        />
      )}

      {/* Registered Backend Services Table */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Registered Backend Services
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Active backend services published through the API gateway.
            </p>
          </div>
          <div className="relative w-full sm:w-64">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5 pointer-events-none" />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter services or upstreams..."
              aria-label="Filter registered backend services"
              className="w-full pl-9 pr-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
        </div>

        {visibleServices.length === 0 ? (
          <div className="py-12 px-6 text-center">
            <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
              No matching backend services found
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Upload an OpenAPI JSON specification above to auto-map your first backend service.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-6">Service &amp; Upstream</th>
                  <th className="py-3 px-4">Tenant</th>
                  <th className="py-3 px-4">Gateway Policies</th>
                  <th className="py-3 px-4 text-right">Routes</th>
                  <th className="py-3 px-4">State</th>
                  <th className="py-3 px-6 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {visibleServices.map((svc) => {
                  const tenant = tenantMap.get(svc.tenantId);
                  return (
                    <tr key={svc.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="py-3.5 px-6">
                        <div className="font-medium text-sm text-slate-900 dark:text-slate-100">
                          {svc.name}
                        </div>
                        <div className="font-mono text-slate-500 dark:text-slate-400 mt-0.5">
                          {svc.upstreamBaseUrl} · v{svc.version}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 text-slate-700 dark:text-slate-300">
                        {tenant?.name || svc.tenantId}
                      </td>
                      <td className="py-3.5 px-4 text-slate-600 dark:text-slate-400">
                        {svc.rateLimitRpm} rpm · {svc.loadBalancerAlgo.replaceAll('_', ' ')} ·{' '}
                        {svc.converterMode.replaceAll('_', ' ')}
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {svc.routes.length}
                      </td>
                      <td className="py-3.5 px-4">
                        {isAdmin ? (
                          <button
                            type="button"
                            onClick={() => onToggleServiceStatus(svc.id)}
                            aria-label={`Toggle status for ${svc.name}`}
                            className={`font-medium hover:underline ${
                              svc.status === 'active'
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-amber-700 dark:text-amber-400'
                            }`}
                          >
                            {svc.status === 'active' ? 'Active' : 'Paused'}
                          </button>
                        ) : (
                          <span
                            className={`font-medium ${
                              svc.status === 'active'
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-amber-700 dark:text-amber-400'
                            }`}
                          >
                            {svc.status === 'active' ? 'Active' : 'Paused'}
                          </span>
                        )}
                      </td>
                      <td className="py-3.5 px-6 text-right">
                        <div className="inline-flex items-center gap-3">
                          {onSelectApiForConfig && (
                            <button
                              type="button"
                              onClick={() => onSelectApiForConfig(svc.id)}
                              className="inline-flex items-center gap-1 font-medium text-indigo-700 dark:text-indigo-400 hover:underline whitespace-nowrap"
                            >
                              <SlidersHorizontal className="w-3.5 h-3.5" />
                              {isAdmin ? 'Configure' : 'Inspect'}
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => onOpenDocsForService(svc.tenantId, svc.id)}
                            className="inline-flex items-center gap-1 font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
                          >
                            <BookOpen className="w-3.5 h-3.5" />
                            API Docs
                          </button>
                          {isAdmin && (
                            <button
                              type="button"
                              onClick={() => onDeleteService(svc.id)}
                              aria-label={`Delete service ${svc.name}`}
                              className="p-1.5 rounded-md text-slate-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
