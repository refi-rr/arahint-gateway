import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { User } from 'firebase/auth';
import {
  Activity,
  AlertTriangle,
  ArrowRightLeft,
  CheckCircle2,
  Gauge,
  Play,
  RefreshCw,
  RotateCcw,
  Server,
} from 'lucide-react';
import {
  fetchGatewayHealth,
  GatewayHealthProbeResponse,
  StorageMode,
} from '../lib/controlPlaneApi';
import {
  ConverterMode,
  GatewayService,
  LoadBalancerAlgo,
  UserRole,
} from '../types/gateway';
import {
  convertPayload,
  evaluateRateLimit,
  selectUpstreamNode,
} from '../utils/gatewayEngine';

interface TrafficControlSectionProps {
  role: UserRole;
  activeTenantId: string;
  storageMode?: StorageMode;
  firebaseUser?: User | null;
  services: GatewayService[];
  onUpdateServicePolicy: (
    serviceId: string,
    patch: Partial<
      Pick<
        GatewayService,
        'rateLimitRpm' | 'rateLimitBurst' | 'converterMode' | 'loadBalancerAlgo'
      >
    >
  ) => void;
  onToggleNodeHealth: (serviceId: string, nodeId: string) => void;
}

const DEFAULT_JSON_SAMPLE = JSON.stringify(
  {
    transactionId: 'trx_00001',
    merchant: 'Example Merchant',
    amount: 100000,
    currency: 'IDR',
  },
  null,
  2
);

const DEFAULT_XML_SAMPLE = `<?xml version="1.0" encoding="UTF-8"?>
<Payload>
  <reference>REF-0001</reference>
  <count>1</count>
  <verified>true</verified>
</Payload>`;

export const TrafficControlSection: React.FC<TrafficControlSectionProps> = ({
  role,
  storageMode = 'firestore',
  firebaseUser = null,
  services,
  onUpdateServicePolicy,
  onToggleNodeHealth,
}) => {
  const isAdmin = role === 'admin';
  const visibleServices = services;

  const [selectedServiceId, setSelectedServiceId] = useState<string>(
    visibleServices[0]?.id || ''
  );
  const selectedService =
    visibleServices.find((s) => s.id === selectedServiceId) || visibleServices[0];

  // Live gateway health probe (SSRF-safe: probes only server-configured GATEWAY_DATA_PLANE_URL & GATEWAY_ADMIN_URL)
  const canProbeGateway = storageMode === 'postgres' && Boolean(firebaseUser);
  const [gatewayHealth, setGatewayHealth] = useState<GatewayHealthProbeResponse | null>(null);
  const [probingHealth, setProbingHealth] = useState(false);

  const runHealthProbe = useCallback(async () => {
    if (!canProbeGateway || !firebaseUser) return;
    setProbingHealth(true);
    try {
      const result = await fetchGatewayHealth(firebaseUser);
      setGatewayHealth(result);
    } catch {
      setGatewayHealth(null);
    } finally {
      setProbingHealth(false);
    }
  }, [canProbeGateway, firebaseUser]);

  useEffect(() => {
    void runHealthProbe();
  }, [runHealthProbe]);

  // Rate limiter live tester state
  const [rlBuckets, setRlBuckets] = useState<Record<string, number[]>>({});
  const [rlLog, setRlLog] = useState<
    { id: number; status: number; remaining: number; retryAfter: number; time: string }[]
  >([]);

  // Converter playground state
  const [playgroundMode, setPlaygroundMode] = useState<ConverterMode>(
    selectedService?.converterMode || 'json_to_xml'
  );
  const [converterInput, setConverterInput] = useState<string>(DEFAULT_JSON_SAMPLE);

  // Load balancer simulator state
  const [lbCounter, setLbCounter] = useState(0);
  const [ketamaKey, setKetamaKey] = useState('tenant-session-402');
  const [lastPickedPeer, setLastPickedPeer] = useState<string | null>(null);

  const conversionOutput = useMemo(
    () => convertPayload(converterInput, playgroundMode),
    [converterInput, playgroundMode]
  );

  if (!selectedService) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center">
        <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
          No backend services available for traffic control
        </p>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
          Register an OpenAPI service first to configure rate limits, message conversion, and load balancing.
        </p>
      </div>
    );
  }

  const enabledPeerCount = selectedService.upstreamNodes.filter((n) => n.healthy).length;
  const dataPlaneDown = gatewayHealth !== null && !gatewayHealth.dataPlane.reachable;

  const handleRateLimitHit = () => {
    const key = selectedService.id;
    const result = evaluateRateLimit(
      rlBuckets,
      key,
      selectedService.rateLimitRpm,
      Date.now()
    );
    setRlBuckets(result.nextState);
    setRlLog((prev) => [
      {
        id: Date.now() + prev.length,
        status: result.allowed ? 200 : 429,
        remaining: result.remaining,
        retryAfter: result.retryAfterSec,
        time: new Date().toLocaleTimeString(),
      },
      ...prev.slice(0, 5),
    ]);
  };

  const handleSimulateLb = () => {
    const picked = selectUpstreamNode(
      selectedService.upstreamNodes,
      selectedService.loadBalancerAlgo,
      lbCounter,
      ketamaKey
    );
    setLbCounter((c) => c + 1);
    setLastPickedPeer(
      picked
        ? `${picked.host}:${picked.port} (${picked.region})`
        : '503 Service Unavailable — No enabled peers'
    );
  };

  return (
    <div className="space-y-6 min-w-0">
      {/* Service Selector Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl px-5 sm:px-6 py-4">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Active Policy Target Service
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Changes apply immediately to gateway routing and the Interactive API Docs.
          </p>
        </div>
        <div className="w-full sm:w-auto sm:min-w-[260px] sm:max-w-[400px]">
          <label htmlFor="traffic-service-select" className="sr-only">
            Select service to configure traffic policies
          </label>
          <select
            id="traffic-service-select"
            value={selectedService.id}
            onChange={(e) => {
              setSelectedServiceId(e.target.value);
              const nextSvc = visibleServices.find((s) => s.id === e.target.value);
              if (nextSvc) setPlaygroundMode(nextSvc.converterMode);
              setLastPickedPeer(null);
            }}
            className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          >
            {visibleServices.map((svc) => (
              <option key={svc.id} value={svc.id}>
                {svc.name} ({svc.slug})
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* 1. Rate Limiter + Load Balancer Grid (stack cleanly until xl so dual sidebars never squeeze cards) */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6 items-stretch">
        {/* Rate Limiter Panel */}
        <section className="min-w-0 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 sm:px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-start justify-between gap-2">
            <div className="flex items-center gap-2.5 min-w-0">
              <Gauge className="w-4 h-4 shrink-0 text-blue-700 dark:text-blue-400" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Request Rate Limiter
              </h3>
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
              {selectedService.rateLimitRpm} rpm / burst {selectedService.rateLimitBurst}
            </span>
          </div>

          <div className="p-5 sm:p-6 space-y-5 flex-1 flex flex-col">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-end">
              <div className="min-w-0">
                <label
                  htmlFor="rl-rpm-input"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5 leading-snug"
                >
                  Requests per Minute
                </label>
                <input
                  id="rl-rpm-input"
                  type="number"
                  disabled={!isAdmin}
                  min={1}
                  max={100000}
                  value={selectedService.rateLimitRpm}
                  onChange={(e) =>
                    onUpdateServicePolicy(selectedService.id, {
                      rateLimitRpm: Math.max(1, Number(e.target.value) || 1),
                    })
                  }
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-60 disabled:cursor-not-allowed"
                />
              </div>
              <div className="min-w-0">
                <label
                  htmlFor="rl-burst-input"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5 leading-snug"
                >
                  Burst Tolerance
                </label>
                <input
                  id="rl-burst-input"
                  type="number"
                  disabled={!isAdmin}
                  min={1}
                  max={50000}
                  value={selectedService.rateLimitBurst}
                  onChange={(e) =>
                    onUpdateServicePolicy(selectedService.id, {
                      rateLimitBurst: Math.max(1, Number(e.target.value) || 1),
                    })
                  }
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-60 disabled:cursor-not-allowed"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleRateLimitHit}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 transition-colors whitespace-nowrap"
              >
                <Play className="w-3.5 h-3.5 shrink-0" />
                Send Test Hit
              </button>
              <button
                type="button"
                onClick={() => {
                  setRlBuckets((prev) => ({ ...prev, [selectedService.id]: [] }));
                  setRlLog([]);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
              >
                <RotateCcw className="w-3.5 h-3.5 shrink-0" />
                Reset Window
              </button>
            </div>

            <div className="border-t border-slate-200 dark:border-slate-800 pt-3.5 mt-auto">
              <p className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
                Recent Rate-Limit Evaluations
              </p>
              {rlLog.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                  Click &quot;Send Test Hit&quot; to test token exhaustion and 429 Retry-After headers.
                </p>
              ) : (
                <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-xs font-mono tabular-nums">
                  {rlLog.map((entry) => (
                    <li
                      key={entry.id}
                      className="py-2 flex flex-wrap items-center justify-between gap-2"
                    >
                      <span
                        className={
                          entry.status === 200
                            ? 'text-emerald-700 dark:text-emerald-400 font-semibold'
                            : 'text-red-600 dark:text-red-400 font-semibold'
                        }
                      >
                        HTTP {entry.status} {entry.status === 200 ? 'ALLOWED' : 'RATE LIMITED'}
                      </span>
                      <span className="text-slate-600 dark:text-slate-400">
                        {entry.status === 200
                          ? `Remaining: ${entry.remaining}`
                          : `Retry-After: ${entry.retryAfter}s`}
                        {' · '}
                        {entry.time}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </section>

        {/* Load Balancer Panel */}
        <section className="min-w-0 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 sm:px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-start justify-between gap-2">
            <div className="flex items-center gap-2.5 min-w-0">
              <Server className="w-4 h-4 shrink-0 text-blue-700 dark:text-blue-400" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Backend Load Balancer &amp; Pool Status
              </h3>
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
              {enabledPeerCount}/{selectedService.upstreamNodes.length} enabled (manual)
            </span>
          </div>

          <div className="p-5 sm:p-6 space-y-4 flex-1 flex flex-col">
            {/* Live Rust Gateway Probe (Honest Status, SSRF-Safe) */}
            {canProbeGateway && (
              <div
                className={`rounded-lg border px-3.5 py-2.5 text-xs space-y-1.5 ${
                  dataPlaneDown
                    ? 'border-amber-300 dark:border-amber-800 bg-amber-50/80 dark:bg-amber-950/30 text-amber-900 dark:text-amber-200'
                    : gatewayHealth?.dataPlane.reachable
                      ? 'border-emerald-200 dark:border-emerald-900 bg-emerald-50/60 dark:bg-emerald-950/20 text-emerald-900 dark:text-emerald-200'
                      : 'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50 text-slate-600 dark:text-slate-400'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 font-medium">
                    {dataPlaneDown ? (
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
                    ) : gatewayHealth?.dataPlane.reachable ? (
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <Activity className="w-3.5 h-3.5 shrink-0" />
                    )}
                    Live Gateway Probe
                  </span>
                  <button
                    type="button"
                    disabled={probingHealth}
                    onClick={() => void runHealthProbe()}
                    className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium rounded border border-current/25 hover:bg-black/5 dark:hover:bg-white/10 disabled:opacity-50"
                  >
                    <RefreshCw className={`w-3 h-3 ${probingHealth ? 'animate-spin' : ''}`} />
                    {probingHealth ? 'Checking…' : 'Check Live'}
                  </button>
                </div>
                {gatewayHealth ? (
                  <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px]">
                    <span>
                      Data Plane (/healthz):{' '}
                      <strong>
                        {gatewayHealth.dataPlane.reachable
                          ? `UP (${gatewayHealth.dataPlane.latencyMs}ms)`
                          : `DOWN — ${gatewayHealth.dataPlane.error || 'unreachable'}`}
                      </strong>
                    </span>
                    <span>
                      Admin (/readyz):{' '}
                      <strong>
                        {gatewayHealth.admin.reachable
                          ? `UP (${gatewayHealth.admin.latencyMs}ms)`
                          : `DOWN — ${gatewayHealth.admin.error || 'unreachable'}`}
                      </strong>
                    </span>
                  </div>
                ) : (
                  <p className="text-[11px]">
                    {probingHealth ? 'Checking configured gateway endpoints…' : 'Probe unavailable.'}
                  </p>
                )}
              </div>
            )}

            <div
              className={`grid gap-3 ${
                selectedService.loadBalancerAlgo === 'ketama_hash'
                  ? 'grid-cols-1 sm:grid-cols-2'
                  : 'grid-cols-1'
              }`}
            >
              <div className="min-w-0">
                <label
                  htmlFor="lb-algo-select"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Traffic Distribution Strategy
                </label>
                <select
                  id="lb-algo-select"
                  disabled={!isAdmin}
                  value={selectedService.loadBalancerAlgo}
                  onChange={(e) =>
                    onUpdateServicePolicy(selectedService.id, {
                      loadBalancerAlgo: e.target.value as LoadBalancerAlgo,
                    })
                  }
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-60 disabled:cursor-not-allowed"
                >
                  <option value="round_robin">Round Robin</option>
                  <option value="least_conn">Least Active Connections</option>
                  <option value="weighted">Weighted Distribution</option>
                  <option value="ketama_hash">Consistent Session Routing (Hash)</option>
                </select>
              </div>
              {selectedService.loadBalancerAlgo === 'ketama_hash' && (
                <div className="min-w-0">
                  <label
                    htmlFor="ketama-key"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Consistent Hash Key
                  </label>
                  <input
                    id="ketama-key"
                    type="text"
                    value={ketamaKey}
                    onChange={(e) => setKetamaKey(e.target.value)}
                    className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                </div>
              )}
            </div>

            <div className="divide-y divide-slate-200 dark:divide-slate-800 border-t border-b border-slate-200 dark:border-slate-800">
              {selectedService.upstreamNodes.map((node) => (
                <div
                  key={node.id}
                  className="py-3 flex flex-wrap items-center justify-between gap-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-mono font-medium text-slate-900 dark:text-slate-100 break-all">
                      {node.host}:{node.port}
                    </div>
                    <div className="text-slate-500 dark:text-slate-400 tabular-nums mt-0.5">
                      {node.region} · weight {node.weight} · {node.activeConnections} active conns
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={!isAdmin}
                    onClick={() => onToggleNodeHealth(selectedService.id, node.id)}
                    title="Manual pool switch only — does not run a live TCP/HTTP probe against this internal host."
                    aria-label={`Toggle pool state for upstream node ${node.host}`}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 disabled:opacity-60 disabled:cursor-not-allowed ${
                      node.healthy
                        ? 'border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/70 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                        : 'border-red-300 dark:border-red-800 bg-red-50 dark:bg-red-950/30 text-red-700 dark:text-red-400 hover:bg-red-100 dark:hover:bg-red-950/50'
                    }`}
                  >
                    {node.healthy ? 'Enabled (manual)' : 'Draining (manual)'}
                  </button>
                </div>
              ))}
            </div>

            <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
              Tombol peer di atas adalah status pool manual (bukan hasil health-check live ke host backend internal). Gunakan Live Gateway Probe atau tab Analytics untuk status real Rust Pingora.
            </p>

            <div className="flex flex-wrap items-center justify-between gap-3 mt-auto">
              <button
                type="button"
                onClick={handleSimulateLb}
                className="px-3.5 py-2 text-xs font-medium rounded-lg bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900 hover:opacity-90 transition-opacity whitespace-nowrap"
              >
                Simulate Next Peer
              </button>
              {lastPickedPeer && (
                <span className="text-xs font-mono text-blue-700 dark:text-blue-400 break-all">
                  Selected: {lastPickedPeer}
                </span>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* 2. Message Converter Playground */}
      <section className="min-w-0 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 sm:px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-2.5 min-w-0">
            <ArrowRightLeft className="w-4 h-4 shrink-0 mt-0.5 text-blue-700 dark:text-blue-400" />
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Message Format Converter
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Convert payloads between JSON, XML, gRPC, or custom response wrappers automatically at the gateway.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {(
              [
                ['json_to_xml', 'JSON -> XML'],
                ['xml_to_json', 'XML -> JSON'],
                ['grpc_transcode', 'gRPC Transcode'],
                ['envelope_wrap', 'Envelope Wrap'],
                ['passthrough', 'Passthrough'],
              ] as [ConverterMode, string][]
            ).map(([mode, label]) => (
              <button
                key={mode}
                type="button"
                onClick={() => {
                  setPlaygroundMode(mode);
                  if (mode === 'xml_to_json' && !converterInput.trim().startsWith('<')) {
                    setConverterInput(DEFAULT_XML_SAMPLE);
                  } else if (mode !== 'xml_to_json' && converterInput.trim().startsWith('<')) {
                    setConverterInput(DEFAULT_JSON_SAMPLE);
                  }
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  playgroundMode === mode
                    ? 'bg-blue-700 text-white'
                    : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="p-5 sm:p-6 grid grid-cols-1 xl:grid-cols-2 gap-5">
          <div className="min-w-0 flex flex-col">
            <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 mb-2">
              <label
                htmlFor="converter-input"
                className="text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Inbound Payload
              </label>
              {isAdmin && (
                <button
                  type="button"
                  title={`Apply mode to ${selectedService.slug}`}
                  onClick={() =>
                    onUpdateServicePolicy(selectedService.id, { converterMode: playgroundMode })
                  }
                  className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
                >
                  Apply mode to service
                </button>
              )}
            </div>
            <textarea
              id="converter-input"
              value={converterInput}
              onChange={(e) => setConverterInput(e.target.value)}
              className="w-full h-[220px] p-3.5 text-xs font-mono leading-relaxed rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600 resize-y"
            />
          </div>

          <div className="min-w-0 flex flex-col">
            <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 mb-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Converted Upstream Output
              </span>
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400 break-all">
                {conversionOutput.contentType}
              </span>
            </div>
            {conversionOutput.ok ? (
              <pre className="w-full h-[220px] p-3.5 text-xs font-mono leading-relaxed rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-100 overflow-auto">
                {conversionOutput.output}
              </pre>
            ) : (
              <div className="w-full h-[220px] p-4 text-xs text-red-600 dark:text-red-400 rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/30 overflow-auto">
                {conversionOutput.error}
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
};
