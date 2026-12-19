import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Database,
  Globe,
  Pause,
  Play,
  RotateCcw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Workflow,
  X,
  XCircle,
} from 'lucide-react';
import { GatewayService } from '../types/gateway';
import {
  buildRequestFlowSimulation,
  FlowScenario,
  FlowStageId,
  FlowStageNode,
} from '../utils/requestFlowSimulator';

interface RequestFlowDiagramProps {
  api: GatewayService;
  autoPlay?: boolean;
  bannerTitle?: string;
  bannerSubtitle?: string;
  onClose?: () => void;
}

const STAGE_ICONS: Record<FlowStageId, React.ReactNode> = {
  client: <Globe className="w-4 h-4" />,
  pqc_edge: <ShieldCheck className="w-4 h-4" />,
  path_auth: <ShieldAlert className="w-4 h-4" />,
  redis_ratelimit: <Database className="w-4 h-4" />,
  policy_converter: <Workflow className="w-4 h-4" />,
  lb_circuit: <Cpu className="w-4 h-4" />,
  upstream: <Server className="w-4 h-4" />,
};

export const RequestFlowDiagram: React.FC<RequestFlowDiagramProps> = ({
  api,
  autoPlay = true,
  bannerTitle = 'Live OpenAPI Request Data Flow Simulation',
  bannerSubtitle = 'Visualizing end-to-end request & response packet flow across Arahint Gateway Rust Pingora, Host Redis, Policy Canvas, and your backend upstream.',
  onClose,
}) => {
  const [selectedRouteIdx, setSelectedRouteIdx] = useState(0);
  const [scenario, setScenario] = useState<FlowScenario>('success_200');
  const [isPlaying, setIsPlaying] = useState(autoPlay);
  // phaseTick: 0..(lastExecIdx) = forward request moving stage by stage; lastExecIdx + 1 = response returning; lastExecIdx + 2 = delivered
  const [phaseTick, setPhaseTick] = useState(0);
  const [inspectedStageId, setInspectedStageId] = useState<FlowStageId | null>(null);
  const [payloadTab, setPayloadTab] = useState<'response' | 'request'>('response');

  const safeRouteIdx = selectedRouteIdx < api.routes.length ? selectedRouteIdx : 0;

  const sim = useMemo(
    () => buildRequestFlowSimulation(api, safeRouteIdx, scenario),
    [api, safeRouteIdx, scenario]
  );

  const lastExecutedIndex = useMemo(() => {
    let idx = 0;
    sim.stages.forEach((st, i) => {
      if (st.status !== 'skipped') idx = i;
    });
    return idx;
  }, [sim.stages]);

  // Reset animation smoothly whenever API, route, or scenario changes
  useEffect(() => {
    setPhaseTick(0);
    setInspectedStageId(null);
    setIsPlaying(autoPlay);
  }, [api.id, safeRouteIdx, scenario, autoPlay]);

  // Step-by-step packet traversal animation
  useEffect(() => {
    if (!isPlaying) return;
    const maxTick = lastExecutedIndex + 2;
    const delayMs = phaseTick === maxTick ? 2400 : 680;
    const timer = window.setTimeout(() => {
      setPhaseTick((prev) => (prev >= maxTick ? 0 : prev + 1));
    }, delayMs);
    return () => window.clearTimeout(timer);
  }, [isPlaying, phaseTick, lastExecutedIndex]);

  const isReturningPhase = phaseTick === lastExecutedIndex + 1;
  const isDeliveredPhase = phaseTick >= lastExecutedIndex + 2;
  const currentActiveStageIndex = Math.min(phaseTick, lastExecutedIndex);

  const activeStage: FlowStageNode =
    sim.stages.find((s) => s.id === inspectedStageId) ||
    sim.stages[currentActiveStageIndex] ||
    sim.stages[0];

  const isErrorScenario = sim.statusCode >= 400;
  const returnWidthPercent = Math.max(
    18,
    Math.round(((lastExecutedIndex + 1) / sim.stages.length) * 100)
  );

  const handleReplay = () => {
    setInspectedStageId(null);
    setPhaseTick(0);
    setIsPlaying(true);
  };

  return (
    <section
      data-testid="flow-diagram-container"
      aria-label="Animated OpenAPI request data flow diagram"
      className="bg-white dark:bg-slate-900 border border-indigo-200/80 dark:border-indigo-900/70 rounded-xl overflow-hidden shadow-xs"
    >
      {/* Header Toolbar */}
      <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 bg-gradient-to-r from-indigo-50/80 via-white to-slate-50/80 dark:from-indigo-950/40 dark:via-slate-900 dark:to-slate-950/60 flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center justify-center w-6 h-6 rounded-md bg-indigo-600 text-white shrink-0">
              <Activity className="w-3.5 h-3.5" />
            </span>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {bannerTitle}
            </h3>
            <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-indigo-100/80 dark:bg-indigo-950/70 text-indigo-800 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800">
              {api.name} v{api.version}
            </span>
            <span
              data-testid="flow-diagram-status"
              className={`text-[11px] font-mono font-semibold px-2 py-0.5 rounded border tabular-nums ${
                isErrorScenario
                  ? 'bg-red-50 dark:bg-red-950/50 text-red-700 dark:text-red-300 border-red-200 dark:border-red-800'
                  : 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800'
              }`}
            >
              {sim.statusCode} {sim.statusText} · {sim.totalLatencyMs}ms
            </span>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400">{bannerSubtitle}</p>
        </div>

        {/* Playback Controls */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setIsPlaying((p) => !p)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
          >
            {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            {isPlaying ? 'Pause' : 'Play'}
          </button>
          <button
            type="button"
            onClick={handleReplay}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Replay
          </button>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close request flow simulation"
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>

      {/* Route & Scenario Controls */}
      <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 min-w-0 flex-1">
          <label
            htmlFor={`flow-route-select-${api.id}`}
            className="text-xs font-medium text-slate-600 dark:text-slate-400 whitespace-nowrap"
          >
            Mapped Endpoint:
          </label>
          <select
            id={`flow-route-select-${api.id}`}
            value={safeRouteIdx}
            onChange={(e) => setSelectedRouteIdx(Number(e.target.value))}
            className="min-w-0 max-w-full sm:max-w-md px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
          >
            {api.routes.length > 0 ? (
              api.routes.map((rt, idx) => (
                <option key={rt.id} value={idx}>
                  {rt.method} {rt.gatewayPath} {rt.summary ? `— ${rt.summary}` : ''}
                </option>
              ))
            ) : (
              <option value={0}>GET {api.contextPath}/health</option>
            )}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Simulation scenario">
          {(
            [
              { id: 'success_200', label: '200 OK Normal' },
              { id: 'auth_401', label: '401 Auth Denied' },
              { id: 'attest_403', label: '403 App Attest' },
              { id: 'ratelimit_429', label: '429 Rate Limit' },
            ] as const
          ).map((sc) => {
            const active = scenario === sc.id;
            return (
              <button
                key={sc.id}
                type="button"
                data-testid={`flow-scenario-${sc.id}`}
                onClick={() => setScenario(sc.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                  active
                    ? sc.id === 'success_200'
                      ? 'bg-emerald-600 border-emerald-600 text-white'
                      : 'bg-red-600 border-red-600 text-white'
                    : 'bg-white dark:bg-slate-900 border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                }`}
              >
                {sc.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Animated Pipeline Diagram Canvas */}
      <div className="p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400">
          <span className="inline-flex items-center gap-1.5 text-indigo-700 dark:text-indigo-300 font-semibold">
            <ArrowRight className="w-3.5 h-3.5" />
            REQUEST PATH (CLIENT → GATEWAY → BACKEND)
          </span>
          <span>
            {isDeliveredPhase
              ? isErrorScenario
                ? `Short-circuited at ${sim.stages[lastExecutedIndex]?.label} — RFC 9457 returned`
                : `Response ${sim.statusCode} delivered in ${sim.totalLatencyMs}ms`
              : isReturningPhase
                ? `Streaming ${sim.statusCode} response packet back to Client App...`
                : `Step ${currentActiveStageIndex + 1}/${sim.stages.length}: ${sim.stages[currentActiveStageIndex]?.label}`}
          </span>
        </div>

        {/* Scrollable horizontal pipeline on smaller screens */}
        <div className="overflow-x-auto pb-1">
          <div className="min-w-[760px] space-y-3.5">
            {/* Forward Request Nodes & Animated Packet Connectors */}
            <div className="flex items-stretch gap-0">
              {sim.stages.map((stage, idx) => {
                const isSkipped = stage.status === 'skipped';
                const isBlocked = stage.status === 'blocked';
                const hasReached = !isSkipped && (phaseTick >= idx || isDeliveredPhase);
                const isCurrent = !isReturningPhase && !isDeliveredPhase && phaseTick === idx;
                const isSelected = activeStage.id === stage.id;
                const isConnectorActive =
                  idx < sim.stages.length - 1 &&
                  sim.stages[idx + 1].status !== 'skipped' &&
                  phaseTick >= idx &&
                  phaseTick <= idx + 1;
                const isConnectorCompleted =
                  idx < sim.stages.length - 1 &&
                  sim.stages[idx + 1].status !== 'skipped' &&
                  (phaseTick > idx + 1 || isReturningPhase || isDeliveredPhase);

                let cardTone =
                  'border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-slate-500 dark:text-slate-400';
                if (isSkipped) {
                  cardTone =
                    'border-dashed border-slate-200 dark:border-slate-800 bg-slate-50/40 dark:bg-slate-950/20 opacity-45';
                } else if (isBlocked && hasReached) {
                  cardTone =
                    'border-red-500 dark:border-red-500 bg-red-50/90 dark:bg-red-950/40 text-red-950 dark:text-red-100';
                } else if (isCurrent) {
                  cardTone =
                    'border-indigo-600 dark:border-indigo-400 bg-indigo-50/90 dark:bg-indigo-950/50 text-indigo-950 dark:text-indigo-50 aegis-active-stage';
                } else if (hasReached) {
                  cardTone =
                    'border-emerald-300 dark:border-emerald-800 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100';
                }

                return (
                  <React.Fragment key={stage.id}>
                    <button
                      type="button"
                      onClick={() => setInspectedStageId(stage.id)}
                      className={`flex-1 min-w-[94px] text-left rounded-xl border-2 p-2 transition-colors duration-150 cursor-pointer flex flex-col justify-between gap-1.5 ${cardTone} ${
                        isSelected && !isCurrent
                          ? 'ring-2 ring-indigo-500/35 ring-offset-1 dark:ring-offset-slate-900'
                          : ''
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span
                          className={`inline-flex items-center justify-center w-6 h-6 rounded-md ${
                            isBlocked && hasReached
                              ? 'bg-red-600 text-white'
                              : isCurrent
                                ? 'bg-indigo-600 text-white'
                                : hasReached
                                  ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-700 dark:text-emerald-300'
                                  : 'bg-slate-200/80 dark:bg-slate-800 text-slate-500 dark:text-slate-400'
                          }`}
                        >
                          {STAGE_ICONS[stage.id]}
                        </span>
                        <span className="text-[10px] font-mono tabular-nums">
                          {isSkipped ? (
                            'skip'
                          ) : isBlocked && hasReached ? (
                            <XCircle className="w-3.5 h-3.5 text-red-600 dark:text-red-400" />
                          ) : hasReached ? (
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                          ) : (
                            `#${stage.stepNumber}`
                          )}
                        </span>
                      </div>

                      <div className="min-w-0">
                        <p className="text-[11px] font-semibold leading-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {stage.label}
                        </p>
                        <p className="text-[10px] font-mono text-slate-500 dark:text-slate-400 truncate mt-0.5">
                          {stage.sublabel}
                        </p>
                      </div>

                      <div className="flex items-center justify-between gap-1 pt-1 border-t border-slate-200/70 dark:border-slate-800/70 text-[10px] font-mono">
                        <span className="truncate text-slate-500 dark:text-slate-400">
                          {stage.protocolTag}
                        </span>
                        {!isSkipped && (
                          <span className="tabular-nums font-semibold text-indigo-700 dark:text-indigo-300 shrink-0">
                            +{stage.latencyMs}ms
                          </span>
                        )}
                      </div>
                    </button>

                    {/* Animated Connector Line between Nodes */}
                    {idx < sim.stages.length - 1 && (
                      <div className="w-5 shrink-0 flex items-center justify-center relative px-0.5">
                        <div
                          className={`w-full h-1 rounded-full relative overflow-hidden transition-colors ${
                            sim.stages[idx + 1].status === 'skipped'
                              ? 'bg-slate-200/60 dark:bg-slate-800/60'
                              : isConnectorCompleted
                                ? 'bg-emerald-400/70 dark:bg-emerald-600/70'
                                : isConnectorActive
                                  ? 'bg-indigo-300 dark:bg-indigo-800'
                                  : 'bg-slate-200 dark:bg-slate-800'
                          }`}
                        >
                          {isConnectorActive && (
                            <span
                              key={`pkt-${idx}-${phaseTick}`}
                              className="aegis-packet-forward absolute top-1/2 -translate-y-1/2 left-0 w-2.5 h-2.5 rounded-full bg-indigo-600 dark:bg-indigo-400 shadow-[0_0_8px_rgba(79,70,229,0.9)]"
                            />
                          )}
                        </div>
                        <ArrowRight
                          className={`w-3 h-3 shrink-0 -ml-1 ${
                            sim.stages[idx + 1].status === 'skipped'
                              ? 'text-slate-300 dark:text-slate-700'
                              : isConnectorCompleted
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : isConnectorActive
                                  ? 'text-indigo-600 dark:text-indigo-400'
                                  : 'text-slate-300 dark:text-slate-700'
                          }`}
                        />
                      </div>
                    )}
                  </React.Fragment>
                );
              })}
            </div>

            {/* Animated Return Response Track (Right -> Left) */}
            <div className="pt-1">
              <div
                className={`rounded-lg border px-3.5 py-2.5 transition-all ${
                  isReturningPhase || isDeliveredPhase
                    ? isErrorScenario
                      ? 'border-red-300 dark:border-red-800 bg-red-50/70 dark:bg-red-950/30'
                      : 'border-emerald-300 dark:border-emerald-800 bg-emerald-50/70 dark:bg-emerald-950/30'
                    : 'border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30'
                }`}
              >
                <div className="flex items-center justify-between gap-3 text-[11px] font-mono mb-2">
                  <span
                    className={`inline-flex items-center gap-1.5 font-semibold ${
                      isErrorScenario
                        ? 'text-red-700 dark:text-red-300'
                        : 'text-emerald-700 dark:text-emerald-300'
                    }`}
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    RESPONSE RETURN TRACK ({sim.statusCode} {sim.statusText} · {sim.responsePreview.contentType.split(';')[0]})
                  </span>
                  <span className="text-slate-500 dark:text-slate-400">
                    X-Request-Id: {sim.traceId}
                  </span>
                </div>

                <div className="w-full bg-slate-200/70 dark:bg-slate-800/70 h-2 rounded-full overflow-hidden relative">
                  <div
                    style={{ width: `${returnWidthPercent}%` }}
                    className={`h-full rounded-full relative overflow-hidden transition-all duration-500 ${
                      isReturningPhase || isDeliveredPhase
                        ? isErrorScenario
                          ? 'bg-red-500/80'
                          : 'bg-emerald-500/80'
                        : 'bg-slate-300 dark:bg-slate-700'
                    }`}
                  >
                    {(isReturningPhase || (isDeliveredPhase && isPlaying)) && (
                      <div className="aegis-packet-return absolute inset-y-0 left-0 w-full">
                        <span
                          className={`inline-block w-8 h-full rounded-full ${
                            isErrorScenario
                              ? 'bg-red-200 shadow-[0_0_12px_rgba(239,68,68,0.95)]'
                              : 'bg-emerald-200 shadow-[0_0_12px_rgba(16,185,129,0.95)]'
                          }`}
                        />
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Bottom Inspector: Active Stage Detail + Request/Response Packet Preview */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 pt-1">
          {/* Active Stage Telemetry Card */}
          <div className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Stage #{activeStage.stepNumber}: {activeStage.label}
                </span>
              </div>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                {activeStage.status === 'skipped' ? 'SKIPPED' : `+${activeStage.latencyMs}ms`}
              </span>
            </div>

            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              {activeStage.detail}
            </p>

            <div className="space-y-1.5 pt-1 border-t border-slate-200 dark:border-slate-800">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Active Stage Signals
              </p>
              {activeStage.headersSummary.map((line) => (
                <div
                  key={line}
                  className="text-[11px] font-mono px-2.5 py-1.5 rounded-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 break-all"
                >
                  {line}
                </div>
              ))}
            </div>
          </div>

          {/* Live Packet Inspector (Request vs Response) */}
          <div className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-100 overflow-hidden flex flex-col">
            <div className="px-4 py-2.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 bg-slate-900/90">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setPayloadTab('response')}
                  className={`px-2.5 py-1 text-[11px] font-mono rounded-md transition-colors ${
                    payloadTab === 'response'
                      ? 'bg-indigo-600 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Gateway Response ({sim.statusCode})
                </button>
                <button
                  type="button"
                  onClick={() => setPayloadTab('request')}
                  className={`px-2.5 py-1 text-[11px] font-mono rounded-md transition-colors ${
                    payloadTab === 'request'
                      ? 'bg-indigo-600 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Client Request ({sim.method})
                </button>
              </div>
              <span className="text-[11px] font-mono text-slate-400 truncate max-w-[260px]">
                {payloadTab === 'response' ? sim.responsePreview.contentType : sim.gatewayPath}
              </span>
            </div>

            <div className="p-3.5 space-y-2.5 overflow-x-auto">
              <div className="flex flex-wrap gap-1.5">
                {Object.entries(
                  payloadTab === 'response'
                    ? sim.responsePreview.headers
                    : sim.requestPreview.headers
                ).map(([k, v]) => (
                  <span
                    key={k}
                    className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300"
                  >
                    <span className="text-indigo-400">{k}:</span> {v}
                  </span>
                ))}
              </div>
              <pre className="text-[11px] font-mono text-emerald-300 leading-relaxed max-h-40 overflow-y-auto whitespace-pre-wrap break-words">
                {payloadTab === 'response' ? sim.responsePreview.body : sim.requestPreview.body}
              </pre>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
