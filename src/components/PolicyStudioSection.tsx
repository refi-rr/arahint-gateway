import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  Code2,
  Database,
  FileCode2,
  FileJson,
  FileText,
  GripVertical,
  KeyRound,
  Layers,
  Play,
  Plus,
  Rocket,
  Save,
  Search,
  Settings2,
  Shield,
  SlidersHorizontal,
  Sparkles,
  Trash2,
  Workflow,
  X,
  XCircle,
  Zap,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { getPolicyPluginById, GRAVITEE_POLICY_CATALOG } from '../data/policyCatalog';
import {
  ApiPropertyItem,
  ApiResourceItem,
  FlowExecutionMode,
  FlowPolicyInstance,
  GatewayService,
  HttpMethod,
  PolicyCategory,
  PolicyPhase,
  PolicyPluginDefinition,
  PolicyStudioFlow,
  Tenant,
} from '../types/gateway';
import { FlowSimulationResult, simulateFlowExecution } from '../utils/canvasGenerator';
import { executePolicyTransformation } from '../utils/gatewayEngine';
import { IntegrationMarkdownModal } from './IntegrationMarkdownModal';
import { RequestFlowDiagram } from './RequestFlowDiagram';

interface PolicyStudioSectionProps {
  api: GatewayService;
  tenant?: Tenant;
  allTenantServices?: GatewayService[];
  gatewayBaseUrl?: string;
  readOnly?: boolean;
  autoShowFlowDiagram?: boolean;
  onDismissAutoFlowDiagram?: () => void;
  onUpdateApi: (
    apiId: string,
    updater: (curr: GatewayService) => GatewayService,
    auditSummary?: string
  ) => void;
  onDeployApi: (apiId: string) => void;
  onOpenAutoCanvasBuilder?: () => void;
}

type StudioTab = 'design' | 'settings' | 'resources' | 'properties';
type PhaseGroupTab = 'initial_connection' | 'event_messages';

const ALL_HTTP_METHODS: HttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

const CATEGORY_BORDER: Record<PolicyCategory, string> = {
  Transformation: 'border-l-indigo-600',
  Security: 'border-l-emerald-600',
  'Traffic Shaping': 'border-l-amber-500',
  'Routing & Scripting': 'border-l-sky-600',
};

const CATEGORY_TEXT: Record<PolicyCategory, string> = {
  Transformation: 'text-indigo-700 dark:text-indigo-400',
  Security: 'text-emerald-700 dark:text-emerald-400',
  'Traffic Shaping': 'text-amber-700 dark:text-amber-400',
  'Routing & Scripting': 'text-sky-700 dark:text-sky-400',
};

function CategoryIcon({ category }: { category: PolicyCategory }) {
  if (category === 'Transformation') return <FileCode2 className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400 shrink-0" />;
  if (category === 'Security') return <Shield className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />;
  if (category === 'Traffic Shaping') return <Zap className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />;
  return <Workflow className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400 shrink-0" />;
}

export const PolicyStudioSection: React.FC<PolicyStudioSectionProps> = ({
  api,
  tenant,
  allTenantServices,
  gatewayBaseUrl,
  readOnly = false,
  autoShowFlowDiagram = false,
  onDismissAutoFlowDiagram,
  onUpdateApi,
  onDeployApi,
  onOpenAutoCanvasBuilder,
}) => {
  const [studioTab, setStudioTab] = useState<StudioTab>('design');
  const [phaseGroup, setPhaseGroup] = useState<PhaseGroupTab>('initial_connection');
  const [selectedFlowId, setSelectedFlowId] = useState<string>(api.policyFlows[0]?.id || '');
  const [outOfSync, setOutOfSync] = useState(false);
  const [mdModalOpen, setMdModalOpen] = useState(false);
  const [showFlowDiagram, setShowFlowDiagram] = useState(autoShowFlowDiagram);

  // Interactive Canvas state: Zoom, HTML5 Drag & Drop, Live Flow Simulation
  const [canvasZoom, setCanvasZoom] = useState<0.85 | 1 | 1.15>(1);
  const [draggingPolicy, setDraggingPolicy] = useState<{ id: string; phase: PolicyPhase } | null>(null);
  const [dropTarget, setDropTarget] = useState<{ phase: PolicyPhase; index: number } | null>(null);
  const [simExpanded, setSimExpanded] = useState(false);
  const [simHasClientKey, setSimHasClientKey] = useState(true);
  const [simPayload, setSimPayload] = useState(
    JSON.stringify({ transactionId: 'trx_90211', amount: 1500000, currency: 'IDR', status: 'SETTLED' }, null, 2)
  );
  const [flowSimResult, setFlowSimResult] = useState<FlowSimulationResult | null>(null);

  useEffect(() => {
    setSelectedFlowId(api.policyFlows[0]?.id || '');
    setFlowSimResult(null);
    setOutOfSync(false);
  }, [api.id]);

  useEffect(() => {
    if (autoShowFlowDiagram) {
      setShowFlowDiagram(true);
    }
  }, [autoShowFlowDiagram, api.id]);

  // Create Flow modal state
  const [creatingFlowScope, setCreatingFlowScope] = useState<{
    scope: 'COMMON' | 'PLAN';
    planId?: string;
  } | null>(null);
  const [newFlowName, setNewFlowName] = useState('');
  const [newFlowPath, setNewFlowPath] = useState('/v2/payments');
  const [newFlowOperator, setNewFlowOperator] = useState<'STARTS_WITH' | 'EQUALS'>('STARTS_WITH');
  const [newFlowMethods, setNewFlowMethods] = useState<HttpMethod[]>(['POST', 'GET']);
  const [newFlowCondition, setNewFlowCondition] = useState('');

  // Right Drawer state: Catalog vs Config
  const [drawerMode, setDrawerMode] = useState<'closed' | 'catalog' | 'config'>('closed');
  const [targetPhase, setTargetPhase] = useState<PolicyPhase>('REQUEST');
  const [insertIndex, setInsertIndex] = useState<number | null>(null);
  const [catalogSearch, setCatalogSearch] = useState('');
  const [catalogCategory, setCatalogCategory] = useState<'All' | 'Format Converters' | PolicyCategory>('All');

  // Policy Configuration draft state
  const [editingPolicyId, setEditingPolicyId] = useState<string | null>(null);
  const [draftPluginId, setDraftPluginId] = useState<string>('json-to-xml');
  const [draftDescription, setDraftDescription] = useState('');
  const [draftCondition, setDraftCondition] = useState('');
  const [draftEnabled, setDraftEnabled] = useState(true);
  const [draftConfig, setDraftConfig] = useState<Record<string, string | number | boolean>>({});

  // Live Format Converter Sandbox inside Policy Config Drawer
  const [sandboxInput, setSandboxInput] = useState('');
  const [sandboxResult, setSandboxResult] = useState<{
    ok: boolean;
    contentType: string;
    output: string;
    error?: string;
  } | null>(null);

  // Resources & Properties draft state
  const [newResName, setNewResName] = useState('');
  const [newResType, setNewResType] = useState<ApiResourceItem['type']>('cache-redis');
  const [newResEndpoint, setNewResEndpoint] = useState('');
  const [newPropKey, setNewPropKey] = useState('');
  const [newPropVal, setNewPropVal] = useState('');
  const [newPropEncrypted, setNewPropEncrypted] = useState(false);

  const selectedFlow: PolicyStudioFlow | undefined =
    api.policyFlows.find((f) => f.id === selectedFlowId) || api.policyFlows[0];

  const commonFlows = useMemo(
    () => api.policyFlows.filter((f) => f.scope === 'COMMON'),
    [api.policyFlows]
  );

  const activePluginDef: PolicyPluginDefinition | undefined = useMemo(
    () => getPolicyPluginById(draftPluginId),
    [draftPluginId]
  );

  const filteredCatalog = useMemo(() => {
    const q = catalogSearch.trim().toLowerCase();
    return GRAVITEE_POLICY_CATALOG.filter((p) => {
      if (!p.phases.includes(targetPhase)) return false;
      if (catalogCategory === 'Format Converters' && !p.isFormatConverter) return false;
      if (
        catalogCategory !== 'All' &&
        catalogCategory !== 'Format Converters' &&
        p.category !== catalogCategory
      ) {
        return false;
      }
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.id.toLowerCase().includes(q) ||
        p.shortDescription.toLowerCase().includes(q)
      );
    });
  }, [catalogSearch, catalogCategory, targetPhase]);

  const mutateFlows = (
    updater: (flows: PolicyStudioFlow[]) => PolicyStudioFlow[],
    auditSummary: string
  ) => {
    if (readOnly) return;
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        policyFlows: updater(curr.policyFlows),
      }),
      auditSummary
    );
    setOutOfSync(true);
  };

  const handleOpenCatalog = (phase: PolicyPhase, index: number | null = null) => {
    if (readOnly) return;
    setTargetPhase(phase);
    setInsertIndex(index);
    setCatalogSearch('');
    setCatalogCategory('All');
    setDrawerMode('catalog');
  };

  const handleSelectCatalogPlugin = (plugin: PolicyPluginDefinition) => {
    setEditingPolicyId(null);
    setDraftPluginId(plugin.id);
    setDraftDescription(plugin.shortDescription);
    setDraftCondition('');
    setDraftEnabled(true);
    setDraftConfig({ ...plugin.defaultConfig });
    setSandboxInput(plugin.sampleInput || '');
    setSandboxResult(null);
    setDrawerMode('config');
  };

  const handleOpenEditPolicy = (policy: FlowPolicyInstance) => {
    const def = getPolicyPluginById(policy.pluginId);
    setEditingPolicyId(policy.id);
    setTargetPhase(policy.phase);
    setDraftPluginId(policy.pluginId);
    setDraftDescription(policy.description);
    setDraftCondition(policy.condition);
    setDraftEnabled(policy.enabled);
    setDraftConfig({ ...policy.config });
    setSandboxInput(def?.sampleInput || '');
    setSandboxResult(null);
    setDrawerMode('config');
  };

  const handleSavePolicyDrawer = () => {
    if (!selectedFlow || !activePluginDef) return;
    if (editingPolicyId) {
      mutateFlows(
        (flows) =>
          flows.map((fl) =>
            fl.id === selectedFlow.id
              ? {
                  ...fl,
                  policies: fl.policies.map((p) =>
                    p.id === editingPolicyId
                      ? {
                          ...p,
                          description: draftDescription.trim() || activePluginDef.shortDescription,
                          condition: draftCondition.trim(),
                          enabled: draftEnabled,
                          config: { ...draftConfig },
                        }
                      : p
                  ),
                }
              : fl
          ),
        `Updated "${activePluginDef.name}" policy in flow "${selectedFlow.name}"`
      );
    } else {
      const created: FlowPolicyInstance = {
        id: `pol_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 5)}`,
        pluginId: activePluginDef.id,
        name: activePluginDef.name,
        category: activePluginDef.category,
        phase: targetPhase,
        enabled: draftEnabled,
        description: draftDescription.trim() || activePluginDef.shortDescription,
        condition: draftCondition.trim(),
        config: { ...draftConfig },
      };

      mutateFlows(
        (flows) =>
          flows.map((fl) => {
            if (fl.id !== selectedFlow.id) return fl;
            if (insertIndex === null) {
              return { ...fl, policies: [...fl.policies, created] };
            }
            const phasePolicies = fl.policies.filter((p) => p.phase === targetPhase);
            const otherPolicies = fl.policies.filter((p) => p.phase !== targetPhase);
            const updatedPhase = [...phasePolicies];
            updatedPhase.splice(Math.max(0, Math.min(insertIndex, updatedPhase.length)), 0, created);
            return { ...fl, policies: [...otherPolicies, ...updatedPhase] };
          }),
        `Added "${activePluginDef.name}" (${targetPhase}) to flow "${selectedFlow.name}"`
      );
    }
    setDrawerMode('closed');
  };

  const handleTogglePolicy = (policyId: string) => {
    if (!selectedFlow) return;
    mutateFlows(
      (flows) =>
        flows.map((fl) =>
          fl.id === selectedFlow.id
            ? {
                ...fl,
                policies: fl.policies.map((p) =>
                  p.id === policyId ? { ...p, enabled: !p.enabled } : p
                ),
              }
            : fl
        ),
      `Toggled policy state in "${selectedFlow.name}"`
    );
  };

  const handleDeletePolicy = (policyId: string) => {
    if (!selectedFlow) return;
    mutateFlows(
      (flows) =>
        flows.map((fl) =>
          fl.id === selectedFlow.id
            ? { ...fl, policies: fl.policies.filter((p) => p.id !== policyId) }
            : fl
        ),
      `Removed policy from "${selectedFlow.name}"`
    );
  };

  const handleMovePolicy = (phase: PolicyPhase, policyId: string, direction: -1 | 1) => {
    if (!selectedFlow) return;
    mutateFlows(
      (flows) =>
        flows.map((fl) => {
          if (fl.id !== selectedFlow.id) return fl;
          const phaseList = fl.policies.filter((p) => p.phase === phase);
          const others = fl.policies.filter((p) => p.phase !== phase);
          const idx = phaseList.findIndex((p) => p.id === policyId);
          const targetIdx = idx + direction;
          if (idx < 0 || targetIdx < 0 || targetIdx >= phaseList.length) return fl;
          const reordered = [...phaseList];
          const [moved] = reordered.splice(idx, 1);
          reordered.splice(targetIdx, 0, moved);
          return { ...fl, policies: [...others, ...reordered] };
        }),
      `Reordered ${phase} policies in "${selectedFlow.name}"`
    );
    setFlowSimResult(null);
  };

  const handleDropPolicyAt = (targetLanePhase: PolicyPhase, targetIdx: number) => {
    if (!selectedFlow || !draggingPolicy) return;
    const { id: draggedId } = draggingPolicy;
    mutateFlows(
      (flows) =>
        flows.map((fl) => {
          if (fl.id !== selectedFlow.id) return fl;
          const dragged = fl.policies.find((p) => p.id === draggedId);
          if (!dragged) return fl;
          const withoutDragged = fl.policies.filter((p) => p.id !== draggedId);
          const targetPhaseList = withoutDragged.filter((p) => p.phase === targetLanePhase);
          const otherPhases = withoutDragged.filter((p) => p.phase !== targetLanePhase);
          const movedPolicy: FlowPolicyInstance = { ...dragged, phase: targetLanePhase };
          const clampedIdx = Math.max(0, Math.min(targetIdx, targetPhaseList.length));
          const updatedTarget = [...targetPhaseList];
          updatedTarget.splice(clampedIdx, 0, movedPolicy);
          return { ...fl, policies: [...otherPhases, ...updatedTarget] };
        }),
      `Moved policy via drag-and-drop to ${targetLanePhase} phase in "${selectedFlow.name}"`
    );
    setDraggingPolicy(null);
    setDropTarget(null);
    setFlowSimResult(null);
  };

  const handleRunCanvasSimulation = () => {
    if (!selectedFlow) return;
    const order: [PolicyPhase, PolicyPhase] =
      phaseGroup === 'initial_connection' ? ['REQUEST', 'RESPONSE'] : ['PUBLISH', 'SUBSCRIBE'];
    const result = simulateFlowExecution(selectedFlow, order, simPayload, simHasClientKey);
    setFlowSimResult(result);
    setSimExpanded(true);
  };

  const simStepByPolicyId = useMemo(() => {
    const map = new Map<string, FlowSimulationResult['steps'][number]>();
    if (!flowSimResult) return map;
    for (const s of flowSimResult.steps) {
      map.set(s.policyId, s);
    }
    return map;
  }, [flowSimResult]);

  const handleCreateFlow = (e: React.FormEvent) => {
    e.preventDefault();
    if (!creatingFlowScope || !newFlowName.trim()) return;
    const created: PolicyStudioFlow = {
      id: `flow_${Date.now().toString(36)}`,
      name: newFlowName.trim(),
      scope: creatingFlowScope.scope,
      planId: creatingFlowScope.planId,
      enabled: true,
      pathOperator: newFlowOperator,
      path: newFlowPath.trim().startsWith('/') ? newFlowPath.trim() : `/${newFlowPath.trim() || ''}`,
      methods: newFlowMethods.length > 0 ? newFlowMethods : ['GET', 'POST'],
      operations: ['PUBLISH', 'SUBSCRIBE'],
      condition: newFlowCondition.trim(),
      policies: [],
    };
    mutateFlows((flows) => [...flows, created], `Created ${created.scope.toLowerCase()} flow "${created.name}"`);
    setSelectedFlowId(created.id);
    setCreatingFlowScope(null);
    setNewFlowName('');
    setNewFlowCondition('');
  };

  const handleDeleteFlow = (flowId: string) => {
    const remaining = api.policyFlows.filter((f) => f.id !== flowId);
    mutateFlows(() => remaining, 'Deleted flow from Policy Studio');
    if (selectedFlowId === flowId) {
      setSelectedFlowId(remaining[0]?.id || '');
    }
  };

  const handleRunSandbox = () => {
    const res = executePolicyTransformation(draftPluginId, sandboxInput, draftConfig);
    setSandboxResult(res);
  };

  const handleAddResource = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newResName.trim() || !newResEndpoint.trim()) return;
    const item: ApiResourceItem = {
      id: `res_${Date.now().toString(36)}`,
      name: newResName.trim(),
      type: newResType,
      enabled: true,
      endpoint: newResEndpoint.trim(),
    };
    onUpdateApi(
      api.id,
      (curr) => ({ ...curr, apiResources: [...curr.apiResources, item] }),
      `Added Policy Studio resource "${item.name}"`
    );
    setOutOfSync(true);
    setNewResName('');
    setNewResEndpoint('');
  };

  const handleAddProperty = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newPropKey.trim()) return;
    const item: ApiPropertyItem = {
      key: newPropKey.trim(),
      value: newPropVal.trim(),
      encrypted: newPropEncrypted,
    };
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        apiProperties: [...curr.apiProperties.filter((p) => p.key !== item.key), item],
      }),
      `Saved API property "${item.key}"`
    );
    setOutOfSync(true);
    setNewPropKey('');
    setNewPropVal('');
  };

  const visiblePhases: { phase: PolicyPhase; title: string; startLabel: string; endLabel: string; subtitle: string }[] =
    phaseGroup === 'initial_connection'
      ? [
          {
            phase: 'REQUEST',
            title: 'Request phase',
            startLabel: 'Client',
            endLabel: 'Backend',
            subtitle: 'Runs on incoming client requests before forwarding to the backend service',
          },
          {
            phase: 'RESPONSE',
            title: 'Response phase',
            startLabel: 'Backend',
            endLabel: 'Client',
            subtitle: 'Runs on backend responses before returning to the client (format conversion, headers, masking)',
          },
        ]
      : [
          {
            phase: 'PUBLISH',
            title: 'Publish phase',
            startLabel: 'Producer',
            endLabel: 'Event Broker',
            subtitle: 'Runs on each event message when clients publish via HTTP POST, WebSocket, or Kafka',
          },
          {
            phase: 'SUBSCRIBE',
            title: 'Subscribe phase',
            startLabel: 'Event Broker',
            endLabel: 'Subscriber',
            subtitle: 'Runs on each event message when subscribers consume via SSE, WebSocket, or Webhook (Avro/Protobuf to JSON)',
          },
        ];

  return (
    <div className="space-y-5">
      {/* Gravitee Policy Studio Top Header & Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-0">
        <div className="flex items-center gap-6 overflow-x-auto" role="tablist" aria-label="Policy Studio tabs">
          {(
            [
              { id: 'design', label: 'Design' },
              { id: 'settings', label: 'Settings' },
              { id: 'resources', label: `Resources (${api.apiResources.length})` },
              { id: 'properties', label: `Properties (${api.apiProperties.length})` },
            ] as const
          ).map((t) => {
            const active = studioTab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setStudioTab(t.id)}
                className={`pb-3 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
                  active
                    ? 'border-indigo-600 text-indigo-700 dark:border-indigo-400 dark:text-indigo-300'
                    : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {t.label}
              </button>
            );
          })}
        </div>

        {/* Save, Auto-Generate Canvas & Deploy API Actions */}
        <div className="flex flex-wrap items-center gap-2 pb-2.5">
          {!readOnly && outOfSync && (
            <span className="text-xs font-medium text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/50 border border-amber-200 dark:border-amber-800 px-2.5 py-1 rounded-md whitespace-nowrap">
              API out of sync
            </span>
          )}
          {!readOnly && onOpenAutoCanvasBuilder && (
            <button
              type="button"
              onClick={onOpenAutoCanvasBuilder}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-indigo-200 dark:border-indigo-800 bg-indigo-50/70 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 hover:bg-indigo-100 dark:hover:bg-indigo-900/50 transition-colors whitespace-nowrap"
            >
              <FileJson className="w-3.5 h-3.5" />
              Auto-Generate (OpenAPI / JSON)
            </button>
          )}
          <button
            type="button"
            onClick={() => setShowFlowDiagram((prev) => !prev)}
            data-testid="canvas-toggle-flow-diagram-btn"
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap ${
              showFlowDiagram
                ? 'border-indigo-600 bg-indigo-600 text-white hover:bg-indigo-700'
                : 'border-indigo-200 dark:border-indigo-800 bg-indigo-50/70 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 hover:bg-indigo-100 dark:hover:bg-indigo-900/50'
            }`}
          >
            <Activity className="w-3.5 h-3.5" />
            {showFlowDiagram ? 'Hide Flow Diagram' : 'Animate Request Flow'}
          </button>
          {tenant && (
            <button
              type="button"
              onClick={() => setMdModalOpen(true)}
              data-testid="canvas-export-md-btn"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
            >
              <FileText className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400" />
              Export .md
            </button>
          )}
          {!readOnly && (
            <>
              <button
                type="button"
                onClick={() => {
                  setOutOfSync(false);
                  onUpdateApi(api.id, (curr) => curr, `Saved Policy Studio flows for "${api.name}"`);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
              >
                <Save className="w-3.5 h-3.5" />
                Save
              </button>
              <button
                type="button"
                onClick={() => {
                  setOutOfSync(false);
                  onDeployApi(api.id);
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors whitespace-nowrap"
              >
                <Rocket className="w-3.5 h-3.5" />
                Deploy API
              </button>
            </>
          )}
        </div>
      </div>

      {/* Animated Request Data Flow Diagram (auto-opens after OpenAPI import or toggled anytime) */}
      {studioTab === 'design' && showFlowDiagram && (
        <RequestFlowDiagram
          api={api}
          autoPlay
          bannerTitle={
            autoShowFlowDiagram
              ? 'OpenAPI Imported Successfully — Animated Request Data Flow'
              : 'Live Request Data Flow Simulation'
          }
          onClose={() => {
            setShowFlowDiagram(false);
            onDismissAutoFlowDiagram?.();
          }}
        />
      )}

      {/* === TAB 1: DESIGN (GRAVITEE v4 VISUAL POLICY STUDIO) === */}
      {studioTab === 'design' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
          {/* LEFT PANEL: Plan Flows & Common Flows */}
          <aside className="xl:col-span-3 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Layers className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-300">
                  Policy Studio Flows
                </h2>
              </div>
              <span className="text-[11px] font-mono text-slate-500">
                {api.flowExecutionMode === 'BEST_MATCH' ? 'Best Match' : 'Default'}
              </span>
            </div>

            <div className="p-3 space-y-5">
              {/* Plan Flows Section */}
              <div className="space-y-2">
                <div className="px-1 flex items-center justify-between">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Plan flows
                  </span>
                </div>
                <div className="space-y-2">
                  {api.plans.map((plan) => {
                    const planFlows = api.policyFlows.filter(
                      (f) => f.scope === 'PLAN' && f.planId === plan.id
                    );
                    return (
                      <div
                        key={plan.id}
                        className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 overflow-hidden"
                      >
                        <div className="px-2.5 py-2 flex items-center justify-between gap-2 border-b border-slate-200/70 dark:border-slate-800/70">
                          <div className="min-w-0">
                            <p className="text-xs font-semibold text-slate-800 dark:text-slate-200 truncate">
                              {plan.name}
                            </p>
                            <p className="text-[10px] font-mono text-slate-500">
                              {plan.securityType} · {planFlows.length} flow{planFlows.length === 1 ? '' : 's'}
                            </p>
                          </div>
                          {!readOnly && (
                            <button
                              type="button"
                              onClick={() => setCreatingFlowScope({ scope: 'PLAN', planId: plan.id })}
                              aria-label={`Add flow to plan ${plan.name}`}
                              title={`Add flow to ${plan.name}`}
                              className="p-1 rounded-md text-indigo-700 dark:text-indigo-400 hover:bg-indigo-50 dark:hover:bg-indigo-950/40 shrink-0"
                            >
                              <Plus className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>

                        {planFlows.length === 0 ? (
                          <p className="px-2.5 py-2 text-[11px] text-slate-400 italic">
                            No plan-specific flows
                          </p>
                        ) : (
                          <div className="p-1.5 space-y-1">
                            {planFlows.map((fl) => {
                              const active = selectedFlow?.id === fl.id;
                              return (
                                <button
                                  key={fl.id}
                                  type="button"
                                  onClick={() => setSelectedFlowId(fl.id)}
                                  className={`w-full text-left px-2.5 py-2 rounded-md text-xs transition-colors flex items-center justify-between gap-2 ${
                                    active
                                      ? 'bg-indigo-600 text-white font-medium'
                                      : 'text-slate-700 dark:text-slate-300 hover:bg-white dark:hover:bg-slate-900'
                                  }`}
                                >
                                  <span className="truncate">{fl.name}</span>
                                  <span
                                    className={`text-[10px] font-mono shrink-0 ${
                                      active ? 'text-indigo-100' : 'text-slate-400'
                                    }`}
                                  >
                                    {fl.policies.length}
                                  </span>
                                </button>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Common Flows Section */}
              <div className="space-y-2">
                <div className="px-1 flex items-center justify-between">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Common flows
                  </span>
                  {!readOnly && (
                    <button
                      type="button"
                      onClick={() => setCreatingFlowScope({ scope: 'COMMON' })}
                      aria-label="Add Common Flow"
                      className="inline-flex items-center gap-1 text-[11px] font-semibold text-indigo-700 dark:text-indigo-400 hover:underline"
                    >
                      <Plus className="w-3 h-3" />
                      Add flow
                    </button>
                  )}
                </div>

                <div className="space-y-1.5">
                  {commonFlows.map((fl) => {
                    const active = selectedFlow?.id === fl.id;
                    return (
                      <button
                        key={fl.id}
                        type="button"
                        onClick={() => setSelectedFlowId(fl.id)}
                        className={`w-full text-left px-3 py-2.5 rounded-lg border transition-colors ${
                          active
                            ? 'bg-indigo-50 dark:bg-indigo-950/40 border-indigo-400 dark:border-indigo-700 text-indigo-950 dark:text-indigo-100'
                            : 'bg-white dark:bg-slate-950/30 border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/40'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold truncate">{fl.name}</span>
                          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 shrink-0">
                            {fl.policies.length}
                          </span>
                        </div>
                        <div className="mt-1 flex items-center justify-between gap-2 text-[10px] font-mono text-slate-500 dark:text-slate-400">
                          <span className="truncate">{fl.path}</span>
                          <span>{fl.enabled ? 'ON' : 'OFF'}</span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          </aside>

          {/* CENTER CANVAS: Visual Flow Designer */}
          <div className="xl:col-span-9 space-y-4 min-w-0">
            {/* Inline Create Flow Form when triggered */}
            {creatingFlowScope && (
              <form
                onSubmit={handleCreateFlow}
                className="bg-white dark:bg-slate-900 border-2 border-indigo-500/70 rounded-xl p-5 space-y-4 shadow-xs"
              >
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Create {creatingFlowScope.scope === 'COMMON' ? 'Common Flow' : 'Plan Flow'}
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Define path/channel matchers and Gravitee Expression Language trigger rules.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setCreatingFlowScope(null)}
                    aria-label="Cancel flow creation"
                    className="p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                  <div className="md:col-span-5">
                    <label htmlFor="new-flow-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Flow Name
                    </label>
                    <input
                      id="new-flow-name"
                      type="text"
                      value={newFlowName}
                      onChange={(e) => setNewFlowName(e.target.value)}
                      placeholder="e.g. Legacy SOAP-to-JSON Bridge"
                      className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div className="md:col-span-3">
                    <label htmlFor="new-flow-op" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Path Operator
                    </label>
                    <select
                      id="new-flow-op"
                      value={newFlowOperator}
                      onChange={(e) => setNewFlowOperator(e.target.value as 'STARTS_WITH' | 'EQUALS')}
                      className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                    >
                      <option value="STARTS_WITH">STARTS_WITH</option>
                      <option value="EQUALS">EQUALS</option>
                    </select>
                  </div>
                  <div className="md:col-span-4">
                    <label htmlFor="new-flow-path" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Path / Channel
                    </label>
                    <input
                      id="new-flow-path"
                      type="text"
                      value={newFlowPath}
                      onChange={(e) => setNewFlowPath(e.target.value)}
                      className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
                  <div className="md:col-span-6">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      HTTP Methods
                    </span>
                    <div className="flex flex-wrap gap-1.5">
                      {ALL_HTTP_METHODS.map((m) => {
                        const checked = newFlowMethods.includes(m);
                        return (
                          <button
                            key={m}
                            type="button"
                            onClick={() =>
                              setNewFlowMethods((prev) =>
                                prev.includes(m) ? prev.filter((x) => x !== m) : [...prev, m]
                              )
                            }
                            className={`px-2.5 py-1 text-[11px] font-mono rounded-md border transition-colors ${
                              checked
                                ? 'bg-indigo-600 border-indigo-600 text-white'
                                : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                            }`}
                          >
                            {m}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                  <div className="md:col-span-4">
                    <label htmlFor="new-flow-cond" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Condition (Gravitee EL)
                    </label>
                    <input
                      id="new-flow-cond"
                      type="text"
                      value={newFlowCondition}
                      onChange={(e) => setNewFlowCondition(e.target.value)}
                      placeholder="{#request.headers['Accept'] != null}"
                      className="w-full px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div className="md:col-span-2">
                    <button
                      type="submit"
                      className="w-full px-3 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700"
                    >
                      Create Flow
                    </button>
                  </div>
                </div>
              </form>
            )}

            {!selectedFlow ? (
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-12 text-center">
                <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                  No flows configured yet
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  Click &quot;Add flow&quot; on the left panel to design your first policy pipeline.
                </p>
              </div>
            ) : (
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
                {/* Selected Flow Header Bar */}
                <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                        {selectedFlow.name}
                      </h2>
                      <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-indigo-50 dark:bg-indigo-950/60 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800">
                        {selectedFlow.scope === 'COMMON' ? 'Common flow' : 'Plan flow'}
                      </span>
                      <span className="text-xs font-mono text-slate-600 dark:text-slate-400">
                        {selectedFlow.pathOperator} <strong className="text-slate-900 dark:text-slate-100">{selectedFlow.path}</strong>
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                      {selectedFlow.methods.map((m) => (
                        <span
                          key={m}
                          className="font-mono px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300"
                        >
                          {m}
                        </span>
                      ))}
                      {selectedFlow.condition && (
                        <span className="font-mono text-indigo-700 dark:text-indigo-400 ml-1">
                          EL: {selectedFlow.condition}
                        </span>
                      )}
                    </div>
                  </div>

                  {!readOnly && (
                    <div className="flex items-center gap-2.5 shrink-0">
                      <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                        <span>Enabled</span>
                        <button
                          type="button"
                          role="switch"
                          aria-checked={selectedFlow.enabled}
                          aria-label={`Toggle flow ${selectedFlow.name}`}
                          onClick={() =>
                            mutateFlows(
                              (flows) =>
                                flows.map((f) =>
                                  f.id === selectedFlow.id ? { ...f, enabled: !f.enabled } : f
                                ),
                              `${selectedFlow.enabled ? 'Disabled' : 'Enabled'} flow "${selectedFlow.name}"`
                            )
                          }
                          className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
                            selectedFlow.enabled ? 'bg-indigo-600' : 'bg-slate-300 dark:bg-slate-700'
                          }`}
                        >
                          <span
                            className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-white shadow-xs transition-transform ${
                              selectedFlow.enabled ? 'translate-x-4' : 'translate-x-0'
                            }`}
                          />
                        </button>
                      </label>

                      <button
                        type="button"
                        onClick={() => handleDeleteFlow(selectedFlow.id)}
                        aria-label={`Delete flow ${selectedFlow.name}`}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  )}
                </div>

                {/* Gravitee v4 Phase Group Switcher: Initial Connection vs Event Messages */}
                <div className="px-5 pt-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-5" role="tablist" aria-label="Protocol phase group">
                    <button
                      type="button"
                      role="tab"
                      aria-selected={phaseGroup === 'initial_connection'}
                      onClick={() => setPhaseGroup('initial_connection')}
                      className={`pb-2.5 text-xs font-semibold border-b-2 transition-colors ${
                        phaseGroup === 'initial_connection'
                          ? 'border-indigo-600 text-indigo-700 dark:text-indigo-300'
                          : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                      }`}
                    >
                      Initial Connection (Request / Response)
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={phaseGroup === 'event_messages'}
                      onClick={() => setPhaseGroup('event_messages')}
                      className={`pb-2.5 text-xs font-semibold border-b-2 transition-colors ${
                        phaseGroup === 'event_messages'
                          ? 'border-indigo-600 text-indigo-700 dark:text-indigo-300'
                          : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                      }`}
                    >
                      Event Messages (Publish / Subscribe)
                    </button>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 mb-2">
                    {/* Canvas Zoom Controls */}
                    <div className="inline-flex items-center rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 overflow-hidden">
                      <button
                        type="button"
                        onClick={() => setCanvasZoom((z) => (z === 1.15 ? 1 : 0.85))}
                        aria-label="Zoom out canvas"
                        title="Zoom out"
                        className="p-1 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <ZoomOut className="w-3.5 h-3.5" />
                      </button>
                      <span className="px-1.5 text-[11px] font-mono tabular-nums text-slate-700 dark:text-slate-300 border-x border-slate-200 dark:border-slate-800">
                        {Math.round(canvasZoom * 100)}%
                      </span>
                      <button
                        type="button"
                        onClick={() => setCanvasZoom((z) => (z === 0.85 ? 1 : 1.15))}
                        aria-label="Zoom in canvas"
                        title="Zoom in"
                        className="p-1 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <ZoomIn className="w-3.5 h-3.5" />
                      </button>
                    </div>

                    {!readOnly && (
                      <button
                        type="button"
                        onClick={() => {
                          const defaultPhase: PolicyPhase =
                            phaseGroup === 'initial_connection' ? 'RESPONSE' : 'SUBSCRIBE';
                          setTargetPhase(defaultPhase);
                          setInsertIndex(null);
                          setCatalogCategory('Format Converters');
                          setCatalogSearch('');
                          setDrawerMode('catalog');
                        }}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md bg-indigo-50 dark:bg-indigo-950/50 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800 hover:bg-indigo-100 dark:hover:bg-indigo-900/50 transition-colors"
                      >
                        <Sparkles className="w-3.5 h-3.5" />
                        Browse Format Converters
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => setSimExpanded((v) => !v)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md border border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-emerald-900/50 transition-colors"
                    >
                      <Play className="w-3.5 h-3.5" />
                      {simExpanded ? 'Hide Simulator' : 'Test Flow on Canvas'}
                    </button>
                  </div>
                </div>

                {/* Live Interactive Flow Simulator Bar */}
                {simExpanded && (
                  <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div>
                        <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                          Live Canvas Pipeline Simulator
                        </p>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400">
                          Executes policies left-to-right across the visible canvas lanes. Toggle Client API Key / Token to verify 401 gate vs 200 conversion.
                        </p>
                      </div>

                      <div className="flex flex-wrap items-center gap-3">
                        <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={simHasClientKey}
                            onChange={(e) => setSimHasClientKey(e.target.checked)}
                            className="rounded border-slate-300 dark:border-slate-700 text-indigo-600 focus:ring-indigo-600"
                          />
                          Client API Key / OAuth2 Token Present
                        </label>
                        <button
                          type="button"
                          onClick={handleRunCanvasSimulation}
                          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-emerald-600 text-white hover:bg-emerald-700 transition-colors whitespace-nowrap"
                        >
                          <Play className="w-3.5 h-3.5" />
                          Run Flow on Canvas
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                      <div>
                        <label
                          htmlFor="canvas-sim-input"
                          className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1"
                        >
                          Input Payload (JSON or XML)
                        </label>
                        <textarea
                          id="canvas-sim-input"
                          rows={4}
                          value={simPayload}
                          onChange={(e) => setSimPayload(e.target.value)}
                          className="w-full p-2.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                        />
                      </div>

                      <div>
                        <div className="flex items-center justify-between mb-1">
                          <span className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
                            Simulated Output Trace
                          </span>
                          {flowSimResult && (
                            <span
                              data-testid="canvas-sim-status"
                              className={`text-[11px] font-mono font-semibold ${
                                flowSimResult.overallStatus < 300
                                  ? 'text-emerald-700 dark:text-emerald-400'
                                  : 'text-red-600 dark:text-red-400'
                              }`}
                            >
                              HTTP {flowSimResult.overallStatus} · {flowSimResult.finalContentType}
                            </span>
                          )}
                        </div>
                        {flowSimResult ? (
                          <pre
                            data-testid="canvas-sim-output"
                            className="h-[104px] p-2.5 text-[11px] font-mono rounded-lg bg-slate-950 text-slate-100 overflow-auto"
                          >
                            {flowSimResult.finalPayload}
                          </pre>
                        ) : (
                          <div className="h-[104px] rounded-lg border border-dashed border-slate-300 dark:border-slate-700 flex items-center justify-center text-xs text-slate-400 px-3 text-center">
                            Click &quot;Run Flow on Canvas&quot; to execute every node and inspect live payload conversion.
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {/* Visual Execution Phase Lanes */}
                <div className="p-5 space-y-5 bg-[#F8F9FC] dark:bg-slate-950/60">
                  {visiblePhases.map((lane) => {
                    const phasePolicies = selectedFlow.policies.filter(
                      (p) => p.phase === lane.phase
                    );
                    return (
                      <section
                        key={lane.phase}
                        aria-label={lane.title}
                        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden"
                      >
                        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <div className="flex items-center gap-2">
                              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                                {lane.title}
                              </h3>
                              <span className="text-[11px] font-mono text-slate-500 tabular-nums">
                                ({phasePolicies.length} {phasePolicies.length === 1 ? 'policy' : 'policies'})
                              </span>
                            </div>
                            <p className="text-xs text-slate-500 dark:text-slate-400">
                              {lane.subtitle}
                            </p>
                          </div>

                          {!readOnly && (
                            <button
                              type="button"
                              onClick={() => handleOpenCatalog(lane.phase, null)}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-indigo-200 dark:border-indigo-800 bg-indigo-50/60 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 hover:bg-indigo-100 dark:hover:bg-indigo-900/40 transition-colors whitespace-nowrap"
                            >
                              <Plus className="w-3.5 h-3.5" />
                              Add {lane.phase.toLowerCase()} policy
                            </button>
                          )}
                        </div>

                        {/* Horizontal Visual Pipeline Track (Drag & Drop Enabled for Admins) */}
                        <div
                          onDragOver={(e) => {
                            if (!readOnly && draggingPolicy) {
                              e.preventDefault();
                            }
                          }}
                          className="p-4 overflow-x-auto bg-[radial-gradient(#cbd5e1_1px,transparent_1px)] dark:bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:18px_18px]"
                        >
                          <div
                            className="flex items-center gap-1.5 min-w-max origin-left transition-transform duration-150"
                            style={{ transform: canvasZoom === 1 ? undefined : `scale(${canvasZoom})` }}
                          >
                            {/* Start Node */}
                            <div className="px-2.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-semibold text-slate-700 dark:text-slate-300 shadow-2xs">
                              {lane.startLabel}
                            </div>

                            {!readOnly && (
                              <>
                                <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />

                                {/* Initial Insert "+" / Drop Slot */}
                                <button
                                  type="button"
                                  onClick={() => handleOpenCatalog(lane.phase, 0)}
                                  onDragOver={(e) => {
                                    e.preventDefault();
                                    setDropTarget({ phase: lane.phase, index: 0 });
                                  }}
                                  onDragLeave={() => setDropTarget(null)}
                                  onDrop={(e) => {
                                    e.preventDefault();
                                    handleDropPolicyAt(lane.phase, 0);
                                  }}
                                  aria-label={`Insert policy at start of ${lane.title}`}
                                  title={`Click to add or drop a policy at start of ${lane.title}`}
                                  className={`w-7 h-7 rounded-full border-2 border-dashed flex items-center justify-center transition-all shrink-0 ${
                                    dropTarget?.phase === lane.phase && dropTarget?.index === 0
                                      ? 'border-indigo-600 bg-indigo-600 text-white scale-125 ring-4 ring-indigo-300/60'
                                      : 'border-indigo-400 dark:border-indigo-500 bg-white dark:bg-slate-900 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-600 hover:text-white hover:border-indigo-600'
                                  }`}
                                >
                                  <Plus className="w-3.5 h-3.5" />
                                </button>
                              </>
                            )}

                            {phasePolicies.map((pol, idx) => {
                              const def = getPolicyPluginById(pol.pluginId);
                              const simStep = simStepByPolicyId.get(pol.id);
                              const isDraggingThis = draggingPolicy?.id === pol.id;
                              return (
                                <React.Fragment key={pol.id}>
                                  <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />

                                  {/* Draggable Policy Node Card */}
                                  <div
                                    draggable={!readOnly}
                                    onDragStart={(e) => {
                                      if (readOnly) return;
                                      e.dataTransfer.effectAllowed = 'move';
                                      e.dataTransfer.setData('text/plain', pol.id);
                                      setDraggingPolicy({ id: pol.id, phase: lane.phase });
                                    }}
                                    onDragEnd={() => {
                                      setDraggingPolicy(null);
                                      setDropTarget(null);
                                    }}
                                    onDragOver={(e) => {
                                      if (readOnly) return;
                                      e.preventDefault();
                                      setDropTarget({ phase: lane.phase, index: idx });
                                    }}
                                    onDrop={(e) => {
                                      if (readOnly) return;
                                      e.preventDefault();
                                      handleDropPolicyAt(lane.phase, idx);
                                    }}
                                    className={`w-48 shrink-0 rounded-xl border border-l-4 ${CATEGORY_BORDER[pol.category]} bg-white dark:bg-slate-900 shadow-xs transition-all ${readOnly ? '' : 'cursor-grab active:cursor-grabbing'} ${
                                      simStep?.status === 'BLOCKED'
                                        ? 'border-red-500 ring-2 ring-red-400/50'
                                        : simStep?.status === 'PASSED'
                                          ? 'border-emerald-500/80 ring-1 ring-emerald-400/40'
                                          : 'border-slate-200 dark:border-slate-700'
                                    } ${isDraggingThis ? 'opacity-40 scale-95' : pol.enabled ? '' : 'opacity-60'}`}
                                  >
                                    <button
                                      type="button"
                                      onClick={() => handleOpenEditPolicy(pol)}
                                      className="w-full text-left p-3 pb-2 hover:bg-slate-50/80 dark:hover:bg-slate-800/40 rounded-t-xl transition-colors"
                                    >
                                      <div className="flex items-center justify-between gap-1.5">
                                        <span className="inline-flex items-center gap-1 min-w-0">
                                          <GripVertical className="w-3 h-3 text-slate-400 shrink-0" />
                                          <CategoryIcon category={pol.category} />
                                          <span className={`text-[10px] font-semibold uppercase tracking-wide truncate ${CATEGORY_TEXT[pol.category]}`}>
                                            {def?.isFormatConverter ? 'Converter' : pol.category}
                                          </span>
                                        </span>
                                        {def?.enterprise && (
                                          <span className="text-[9px] font-semibold uppercase px-1.5 py-0.5 rounded bg-violet-100 dark:bg-violet-950 text-violet-700 dark:text-violet-300 shrink-0">
                                            EE
                                          </span>
                                        )}
                                      </div>

                                      <p className="mt-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                                        {pol.name}
                                      </p>
                                      <p className="text-[11px] font-mono text-slate-400 truncate">
                                        {pol.pluginId}
                                      </p>
                                      <p className="mt-1 text-[11px] text-slate-600 dark:text-slate-400 line-clamp-2 min-h-[30px]">
                                        {pol.description}
                                      </p>
                                      {pol.condition && (
                                        <p className="mt-1.5 text-[10px] font-mono text-indigo-700 dark:text-indigo-400 bg-indigo-50 dark:bg-indigo-950/50 px-1.5 py-0.5 rounded truncate">
                                          if {pol.condition}
                                        </p>
                                      )}
                                      {simStep && (
                                        <div
                                          className={`mt-2 flex items-center gap-1 text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded ${
                                            simStep.status === 'PASSED'
                                              ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300'
                                              : simStep.status === 'BLOCKED'
                                                ? 'bg-red-50 dark:bg-red-950/50 text-red-700 dark:text-red-300'
                                                : 'bg-slate-100 dark:bg-slate-800 text-slate-500'
                                          }`}
                                        >
                                          {simStep.status === 'PASSED' && <CheckCircle2 className="w-3 h-3 shrink-0" />}
                                          {simStep.status === 'BLOCKED' && <XCircle className="w-3 h-3 shrink-0" />}
                                          <span className="truncate">
                                            {simStep.status === 'BLOCKED'
                                              ? 'BLOCKED 401'
                                              : simStep.status === 'PASSED'
                                                ? `PASSED · ${simStep.latencyMs}ms`
                                                : 'SKIPPED'}
                                          </span>
                                        </div>
                                      )}
                                    </button>

                                    {/* Node Card Footer Controls */}
                                    <div className="px-2.5 py-1.5 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between gap-1 bg-slate-50/70 dark:bg-slate-950/40 rounded-b-xl">
                                      <button
                                        type="button"
                                        role="switch"
                                        aria-checked={pol.enabled}
                                        aria-label={`Toggle ${pol.name} policy`}
                                        disabled={readOnly}
                                        onClick={() => !readOnly && handleTogglePolicy(pol.id)}
                                        className={`relative inline-flex h-4 w-7 shrink-0 rounded-full border-2 border-transparent transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
                                          pol.enabled ? 'bg-indigo-600' : 'bg-slate-300 dark:bg-slate-700'
                                        }`}
                                      >
                                        <span
                                          className={`pointer-events-none inline-block h-3 w-3 rounded-full bg-white transition-transform ${
                                            pol.enabled ? 'translate-x-3' : 'translate-x-0'
                                          }`}
                                        />
                                      </button>

                                      <div className="flex items-center gap-0.5">
                                        {!readOnly && (
                                          <>
                                            <button
                                              type="button"
                                              disabled={idx === 0}
                                              onClick={() => handleMovePolicy(lane.phase, pol.id, -1)}
                                              aria-label={`Move ${pol.name} earlier`}
                                              className="p-1 rounded text-slate-500 hover:text-slate-900 dark:hover:text-white disabled:opacity-30"
                                            >
                                              <ArrowLeft className="w-3 h-3" />
                                            </button>
                                            <button
                                              type="button"
                                              disabled={idx === phasePolicies.length - 1}
                                              onClick={() => handleMovePolicy(lane.phase, pol.id, 1)}
                                              aria-label={`Move ${pol.name} later`}
                                              className="p-1 rounded text-slate-500 hover:text-slate-900 dark:hover:text-white disabled:opacity-30"
                                            >
                                              <ArrowRight className="w-3 h-3" />
                                            </button>
                                          </>
                                        )}
                                        <button
                                          type="button"
                                          onClick={() => handleOpenEditPolicy(pol)}
                                          aria-label={readOnly ? `Inspect ${pol.name}` : `Configure ${pol.name}`}
                                          className="p-1 rounded text-indigo-600 dark:text-indigo-400 hover:bg-indigo-50 dark:hover:bg-indigo-950/50"
                                        >
                                          <SlidersHorizontal className="w-3 h-3" />
                                        </button>
                                        {!readOnly && (
                                          <button
                                            type="button"
                                            onClick={() => handleDeletePolicy(pol.id)}
                                            aria-label={`Remove ${pol.name}`}
                                            className="p-1 rounded text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                                          >
                                            <Trash2 className="w-3 h-3" />
                                          </button>
                                        )}
                                      </div>
                                    </div>
                                  </div>

                                  {!readOnly && (
                                    <>
                                      <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />

                                      {/* Trailing "+" Insert / Drop Slot */}
                                      <button
                                        type="button"
                                        onClick={() => handleOpenCatalog(lane.phase, idx + 1)}
                                        onDragOver={(e) => {
                                          e.preventDefault();
                                          setDropTarget({ phase: lane.phase, index: idx + 1 });
                                        }}
                                        onDragLeave={() => setDropTarget(null)}
                                        onDrop={(e) => {
                                          e.preventDefault();
                                          handleDropPolicyAt(lane.phase, idx + 1);
                                        }}
                                        aria-label={`Insert policy after ${pol.name}`}
                                        title={`Click to add or drop a policy after ${pol.name}`}
                                        className={`w-7 h-7 rounded-full border-2 border-dashed flex items-center justify-center transition-all shrink-0 ${
                                          dropTarget?.phase === lane.phase && dropTarget?.index === idx + 1
                                            ? 'border-indigo-600 bg-indigo-600 text-white scale-125 ring-4 ring-indigo-300/60'
                                            : 'border-indigo-400 dark:border-indigo-500 bg-white dark:bg-slate-900 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-600 hover:text-white hover:border-indigo-600'
                                        }`}
                                      >
                                        <Plus className="w-3.5 h-3.5" />
                                      </button>
                                    </>
                                  )}
                                </React.Fragment>
                              );
                            })}

                            <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />

                            {/* End Node */}
                            <div className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-semibold text-slate-700 dark:text-slate-300 shadow-2xs">
                              {lane.endLabel}
                            </div>
                          </div>
                        </div>
                      </section>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* === TAB 2: SETTINGS (FLOW EXECUTION MODE) === */}
      {studioTab === 'settings' && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex items-center gap-2">
            <Settings2 className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Flow Execution Mode
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Choose whether all matching flows run in order or only the most specific match runs.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {(
              [
                {
                  mode: 'DEFAULT' as FlowExecutionMode,
                  title: 'Default (All Matching Flows)',
                  desc: 'Executes every Plan flow and Common flow whose path, HTTP method, and EL condition match the incoming request in top-down order.',
                },
                {
                  mode: 'BEST_MATCH' as FlowExecutionMode,
                  title: 'Best Match (Most Specific Flow Only)',
                  desc: 'Selects only the single most specific matching flow per scope (Plan + Common), avoiding duplicate format conversions.',
                },
              ] as const
            ).map((opt) => {
              const selected = api.flowExecutionMode === opt.mode;
              return (
                <button
                  key={opt.mode}
                  type="button"
                  disabled={readOnly}
                  onClick={() => {
                    if (readOnly) return;
                    onUpdateApi(
                      api.id,
                      (curr) => ({ ...curr, flowExecutionMode: opt.mode }),
                      `Switched flow execution mode to ${opt.mode}`
                    );
                    setOutOfSync(true);
                  }}
                  className={`text-left p-5 rounded-xl border-2 transition-colors disabled:cursor-default ${
                    selected
                      ? 'border-indigo-600 bg-indigo-50/50 dark:bg-indigo-950/30'
                      : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {opt.title}
                    </span>
                    <span className="text-xs font-mono text-indigo-700 dark:text-indigo-400">
                      {selected ? 'Active' : opt.mode}
                    </span>
                  </div>
                  <p className="mt-2 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    {opt.desc}
                  </p>
                </button>
              );
            })}
          </div>
        </section>
      )}

      {/* === TAB 3: RESOURCES === */}
      {studioTab === 'resources' && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                API Policy Resources
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Shared OAuth2 Identity Providers, Redis Caches, and Confluent Schema Registries referenced by Policy Studio plugins.
              </p>
            </div>
          </div>

          {!readOnly && (
            <form
              onSubmit={handleAddResource}
              className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 rounded-lg p-4"
            >
              <div className="md:col-span-3">
                <label htmlFor="res-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Resource Name
                </label>
                <input
                  id="res-name"
                  type="text"
                  value={newResName}
                  onChange={(e) => setNewResName(e.target.value)}
                  placeholder="e.g. redis-session-store"
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="md:col-span-3">
                <label htmlFor="res-type" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Plugin Type
                </label>
                <select
                  id="res-type"
                  value={newResType}
                  onChange={(e) => setNewResType(e.target.value as ApiResourceItem['type'])}
                  className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                >
                  <option value="oauth2-am-resource">OAuth2 / OIDC Resource</option>
                  <option value="cache-redis">Redis Cache Resource</option>
                  <option value="confluent-schema-registry">Confluent Schema Registry (Avro/Proto)</option>
                  <option value="keycloak-adapter">Keycloak Adapter</option>
                </select>
              </div>
              <div className="md:col-span-4">
                <label htmlFor="res-endpoint" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Endpoint URI
                </label>
                <input
                  id="res-endpoint"
                  type="text"
                  value={newResEndpoint}
                  onChange={(e) => setNewResEndpoint(e.target.value)}
                  placeholder="rediss://cache.aegisgate.mesh:6379/1"
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="md:col-span-2">
                <button
                  type="submit"
                  className="w-full px-3 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700"
                >
                  Add Resource
                </button>
              </div>
            </form>
          )}

          <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
            {api.apiResources.length === 0 ? (
              <p className="p-6 text-xs text-center text-slate-500 dark:text-slate-400">
                No policy resources configured.
              </p>
            ) : (
              api.apiResources.map((res) => (
                <div key={res.id} className="px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div>
                    <p className="font-semibold text-slate-900 dark:text-slate-100">{res.name}</p>
                    <p className="font-mono text-slate-500 dark:text-slate-400">
                      {res.type} · {res.endpoint}
                    </p>
                  </div>
                  {!readOnly && (
                    <button
                      type="button"
                      onClick={() => {
                        onUpdateApi(
                          api.id,
                          (curr) => ({
                            ...curr,
                            apiResources: curr.apiResources.filter((r) => r.id !== res.id),
                          }),
                          `Removed resource "${res.name}"`
                        );
                        setOutOfSync(true);
                      }}
                      aria-label={`Delete resource ${res.name}`}
                      className="p-1.5 text-slate-400 hover:text-red-600"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </section>
      )}

      {/* === TAB 4: PROPERTIES === */}
      {studioTab === 'properties' && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                API Properties (Expression Language Variables)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Reference properties inside Assign Content, Transform Headers, or Dynamic Routing via <code className="font-mono">{`{#properties['key']}`}</code>.
              </p>
            </div>
          </div>

          {!readOnly && (
            <form
              onSubmit={handleAddProperty}
              className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 rounded-lg p-4"
            >
              <div className="md:col-span-4">
                <label htmlFor="prop-key" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Property Key
                </label>
                <input
                  id="prop-key"
                  type="text"
                  value={newPropKey}
                  onChange={(e) => setNewPropKey(e.target.value)}
                  placeholder="e.g. xml.root_namespace"
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="md:col-span-4">
                <label htmlFor="prop-val" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Value
                </label>
                <input
                  id="prop-val"
                  type="text"
                  value={newPropVal}
                  onChange={(e) => setNewPropVal(e.target.value)}
                  placeholder="urn:aegis:clearing:v2"
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="md:col-span-2 pb-1.5">
                <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={newPropEncrypted}
                    onChange={(e) => setNewPropEncrypted(e.target.checked)}
                  />
                  Encrypt
                </label>
              </div>
              <div className="md:col-span-2">
                <button
                  type="submit"
                  className="w-full px-3 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700"
                >
                  Save Property
                </button>
              </div>
            </form>
          )}

          <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
            {api.apiProperties.length === 0 ? (
              <p className="p-6 text-xs text-center text-slate-500 dark:text-slate-400">
                No API properties defined.
              </p>
            ) : (
              api.apiProperties.map((prop) => (
                <div key={prop.key} className="px-4 py-3 flex items-center justify-between gap-3 text-xs font-mono">
                  <div>
                    <span className="font-semibold text-indigo-700 dark:text-indigo-400">{prop.key}</span>
                    <span className="text-slate-400 mx-2">=</span>
                    <span className="text-slate-700 dark:text-slate-300">
                      {prop.encrypted ? '•••••••••••• (encrypted)' : prop.value}
                    </span>
                  </div>
                  {!readOnly && (
                    <button
                      type="button"
                      onClick={() => {
                        onUpdateApi(
                          api.id,
                          (curr) => ({
                            ...curr,
                            apiProperties: curr.apiProperties.filter((p) => p.key !== prop.key),
                          }),
                          `Deleted property "${prop.key}"`
                        );
                        setOutOfSync(true);
                      }}
                      aria-label={`Delete property ${prop.key}`}
                      className="p-1 text-slate-400 hover:text-red-600"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </section>
      )}

      {/* === GRAVITEE RIGHT SLIDE-OVER DRAWER (POLICY CATALOG & POLICY CONFIG) === */}
      {drawerMode !== 'closed' && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <div
            className="fixed inset-0 bg-slate-950/45"
            onClick={() => setDrawerMode('closed')}
            aria-hidden="true"
          />

          <div
            role="dialog"
            aria-modal="true"
            aria-label={
              drawerMode === 'catalog'
                ? `Policies for ${targetPhase} phase`
                : `Configure ${activePluginDef?.name || 'Policy'}`
            }
            className="relative z-10 w-full max-w-xl bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 h-full flex flex-col shadow-2xl"
          >
            {/* Drawer Header */}
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3 shrink-0">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {drawerMode === 'catalog'
                      ? `Policies for ${targetPhase.charAt(0) + targetPhase.slice(1).toLowerCase()} phase`
                      : activePluginDef?.name || 'Configure Policy'}
                  </h2>
                  <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-indigo-50 dark:bg-indigo-950/60 text-indigo-700 dark:text-indigo-300">
                    {targetPhase}
                  </span>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 truncate">
                  {drawerMode === 'catalog'
                    ? 'Select a Gravitee Format Converter, Security, Traffic Shaping, or Routing plugin'
                    : `Plugin ID: ${draftPluginId} · v${activePluginDef?.version || '1.0.0'}`}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setDrawerMode('closed')}
                aria-label="Close policy drawer"
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* DRAWER BODY — MODE A: POLICY CATALOG */}
            {drawerMode === 'catalog' && (
              <div className="flex-1 flex flex-col min-h-0">
                <div className="p-4 border-b border-slate-200 dark:border-slate-800 space-y-3 bg-slate-50/70 dark:bg-slate-950/40 shrink-0">
                  <div className="relative">
                    <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5 pointer-events-none" />
                    <input
                      type="search"
                      value={catalogSearch}
                      onChange={(e) => setCatalogSearch(e.target.value)}
                      placeholder="Search policies (JSON to XML, JOLT, Avro, Assign Content, OAuth2...)"
                      aria-label="Search policy plugins"
                      className="w-full pl-9 pr-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {(
                      [
                        'All',
                        'Format Converters',
                        'Transformation',
                        'Security',
                        'Traffic Shaping',
                        'Routing & Scripting',
                      ] as const
                    ).map((cat) => (
                      <button
                        key={cat}
                        type="button"
                        onClick={() => setCatalogCategory(cat)}
                        className={`px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors ${
                          catalogCategory === cat
                            ? 'bg-indigo-600 text-white'
                            : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                        }`}
                      >
                        {cat}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="flex-1 overflow-y-auto divide-y divide-slate-200 dark:divide-slate-800">
                  {filteredCatalog.length === 0 ? (
                    <p className="p-8 text-xs text-center text-slate-500">
                      No policy plugins match your search for the {targetPhase} phase.
                    </p>
                  ) : (
                    filteredCatalog.map((plugin) => (
                      <div
                        key={plugin.id}
                        className="p-4 hover:bg-slate-50 dark:hover:bg-slate-800/40 flex items-start justify-between gap-4 transition-colors"
                      >
                        <div className="space-y-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <CategoryIcon category={plugin.category} />
                            <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                              {plugin.name}
                            </span>
                            <span className="text-[11px] font-mono text-slate-400">
                              {plugin.id}
                            </span>
                            {plugin.isFormatConverter && (
                              <span className="text-[10px] font-medium px-1.5 py-0.5 rounded bg-indigo-50 dark:bg-indigo-950/60 text-indigo-700 dark:text-indigo-300">
                                Format Converter
                              </span>
                            )}
                            {plugin.enterprise && (
                              <span className="text-[10px] font-medium px-1.5 py-0.5 rounded bg-violet-100 dark:bg-violet-950 text-violet-700 dark:text-violet-300">
                                Enterprise
                              </span>
                            )}
                          </div>
                          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                            {plugin.shortDescription}
                          </p>
                        </div>

                        <button
                          type="button"
                          onClick={() => handleSelectCatalogPlugin(plugin)}
                          className="px-3 py-1.5 text-xs font-medium rounded-lg border border-indigo-600 text-indigo-700 dark:text-indigo-300 hover:bg-indigo-600 hover:text-white transition-colors whitespace-nowrap shrink-0"
                        >
                          Select
                        </button>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}

            {/* DRAWER BODY — MODE B: POLICY CONFIGURATION & LIVE CONVERTER SANDBOX */}
            {drawerMode === 'config' && activePluginDef && (
              <>
                <div className="flex-1 overflow-y-auto p-5 space-y-5">
                  {!editingPolicyId && (
                    <button
                      type="button"
                      onClick={() => setDrawerMode('catalog')}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-indigo-700 dark:text-indigo-400 hover:underline"
                    >
                      <ArrowLeft className="w-3.5 h-3.5" />
                      Back to Policy Catalog
                    </button>
                  )}

                  {/* Common Policy Settings */}
                  <div className="space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                        Policy Execution
                      </span>
                      <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
                        <span>Enabled</span>
                        <input
                          type="checkbox"
                          checked={draftEnabled}
                          onChange={(e) => setDraftEnabled(e.target.checked)}
                        />
                      </label>
                    </div>

                    <div>
                      <label htmlFor="pol-desc" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Description
                      </label>
                      <input
                        id="pol-desc"
                        type="text"
                        value={draftDescription}
                        onChange={(e) => setDraftDescription(e.target.value)}
                        className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                      />
                    </div>

                    <div>
                      <label htmlFor="pol-cond" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Trigger Condition (Gravitee Expression Language)
                      </label>
                      <input
                        id="pol-cond"
                        type="text"
                        value={draftCondition}
                        onChange={(e) => setDraftCondition(e.target.value)}
                        placeholder="{#request.headers['Accept'].contains('xml')}"
                        className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                      />
                    </div>
                  </div>

                  {/* Plugin-Specific Structured Schema Form */}
                  <div className="space-y-3 pt-3 border-t border-slate-200 dark:border-slate-800">
                    <span className="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                      Plugin Configuration ({activePluginDef.id})
                    </span>

                    {Object.entries(draftConfig).map(([key, value]) => {
                      const isMultiline =
                        typeof value === 'string' &&
                        (value.includes('\n') || key.toLowerCase().includes('spec') || key.toLowerCase().includes('template'));

                      if (typeof value === 'boolean') {
                        return (
                          <div key={key} className="flex items-center justify-between py-1">
                            <label htmlFor={`cfg-${key}`} className="text-xs font-medium font-mono text-slate-700 dark:text-slate-300">
                              {key}
                            </label>
                            <button
                              id={`cfg-${key}`}
                              type="button"
                              role="switch"
                              aria-checked={value}
                              onClick={() =>
                                setDraftConfig((prev) => ({ ...prev, [key]: !value }))
                              }
                              className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors ${
                                value ? 'bg-indigo-600' : 'bg-slate-300 dark:bg-slate-700'
                              }`}
                            >
                              <span
                                className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-white transition-transform ${
                                  value ? 'translate-x-4' : 'translate-x-0'
                                }`}
                              />
                            </button>
                          </div>
                        );
                      }

                      if (typeof value === 'number') {
                        return (
                          <div key={key}>
                            <label htmlFor={`cfg-${key}`} className="block text-xs font-medium font-mono text-slate-700 dark:text-slate-300 mb-1">
                              {key}
                            </label>
                            <input
                              id={`cfg-${key}`}
                              type="number"
                              value={value}
                              onChange={(e) =>
                                setDraftConfig((prev) => ({
                                  ...prev,
                                  [key]: Number(e.target.value),
                                }))
                              }
                              className="w-full px-3 py-2 text-xs font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                            />
                          </div>
                        );
                      }

                      return (
                        <div key={key}>
                          <label htmlFor={`cfg-${key}`} className="block text-xs font-medium font-mono text-slate-700 dark:text-slate-300 mb-1">
                            {key}
                          </label>
                          {isMultiline ? (
                            <textarea
                              id={`cfg-${key}`}
                              rows={6}
                              value={String(value)}
                              onChange={(e) =>
                                setDraftConfig((prev) => ({ ...prev, [key]: e.target.value }))
                              }
                              className="w-full p-3 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                            />
                          ) : (
                            <input
                              id={`cfg-${key}`}
                              type="text"
                              value={String(value)}
                              onChange={(e) =>
                                setDraftConfig((prev) => ({ ...prev, [key]: e.target.value }))
                              }
                              className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                            />
                          )}
                        </div>
                      );
                    })}
                  </div>

                  {/* Live Format Converter Sandbox */}
                  {activePluginDef.isFormatConverter && (
                    <div className="space-y-3 pt-4 border-t border-slate-200 dark:border-slate-800">
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-indigo-700 dark:text-indigo-400">
                          <Code2 className="w-3.5 h-3.5" />
                          Live Format Converter Test
                        </span>
                        <button
                          type="button"
                          onClick={handleRunSandbox}
                          className="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-md bg-indigo-600 text-white hover:bg-indigo-700 transition-colors"
                        >
                          <Play className="w-3 h-3" />
                          Test Transformation
                        </button>
                      </div>

                      <div>
                        <label htmlFor="sandbox-input" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                          Sample Payload Input
                        </label>
                        <textarea
                          id="sandbox-input"
                          rows={4}
                          value={sandboxInput}
                          onChange={(e) => setSandboxInput(e.target.value)}
                          className="w-full p-2.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                        />
                      </div>

                      {sandboxResult && (
                        <div
                          data-testid="policy-converter-output"
                          className="rounded-lg border border-slate-200 dark:border-slate-700 overflow-hidden"
                        >
                          <div className="px-3 py-1.5 bg-slate-100 dark:bg-slate-800 text-[11px] font-mono flex items-center justify-between">
                            <span
                              className={
                                sandboxResult.ok
                                  ? 'text-emerald-700 dark:text-emerald-400 font-semibold'
                                  : 'text-red-600 dark:text-red-400 font-semibold'
                              }
                            >
                              {sandboxResult.ok ? 'Transformed Output' : 'Conversion Error'}
                            </span>
                            <span className="text-slate-500">{sandboxResult.contentType}</span>
                          </div>
                          <pre className="p-3 text-xs font-mono bg-slate-950 text-slate-100 overflow-x-auto max-h-52">
                            {sandboxResult.ok ? sandboxResult.output : sandboxResult.error}
                          </pre>
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {/* Drawer Footer */}
                <div className="px-5 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 flex items-center justify-end gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => setDrawerMode('closed')}
                    className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    {readOnly ? 'Close' : 'Cancel'}
                  </button>
                  {!readOnly && (
                    <button
                      type="button"
                      onClick={handleSavePolicyDrawer}
                      className="px-4 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700"
                    >
                      {editingPolicyId ? 'Update policy' : 'Add policy'}
                    </button>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      )}
      {tenant && (
        <IntegrationMarkdownModal
          open={mdModalOpen}
          onClose={() => setMdModalOpen(false)}
          api={api}
          tenant={tenant}
          allTenantServices={allTenantServices}
          gatewayBaseUrl={gatewayBaseUrl}
        />
      )}
    </div>
  );
};
