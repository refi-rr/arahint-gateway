import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { User } from 'firebase/auth';
import {
  Activity,
  Bell,
  Clock,
  History,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  AnalyticsOverviewPayload,
  pgFetchAnalyticsLogs,
  pgFetchAnalyticsOverview,
  RealGatewayLogRow,
  StorageMode,
} from '../lib/controlPlaneApi';
import {
  AlertRule,
  AuditEventRecord,
  GatewayLogEntry,
  GatewayService,
} from '../types/gateway';

export type AnalyticsAuditMode =
  | 'analytics_overview'
  | 'analytics_logs'
  | 'analytics_paths'
  | 'analytics_alerts'
  | 'audit_log'
  | 'audit_history'
  | 'audit_events'
  | 'notifications';

interface ApiAnalyticsAuditSectionProps {
  mode: AnalyticsAuditMode;
  api: GatewayService;
  logs: GatewayLogEntry[];
  auditEvents: AuditEventRecord[];
  storageMode?: StorageMode;
  firebaseUser?: User | null;
  readOnly?: boolean;
  onUpdateApi: (
    apiId: string,
    updater: (curr: GatewayService) => GatewayService,
    auditSummary?: string
  ) => void;
  onRollbackRevision: (apiId: string, revisionLabel: string) => void;
}

interface NotificationHookItem {
  id: string;
  name: string;
  channel: 'Portal' | 'Webhook' | 'Email';
  triggers: string;
  enabled: boolean;
}

const DEFAULT_NOTIFICATION_HOOKS: NotificationHookItem[] = [
  {
    id: 'nh_1',
    name: 'API Lifecycle & Deployment Hook',
    channel: 'Portal',
    triggers: 'API_STARTED, API_STOPPED, API_DEPLOYED',
    enabled: true,
  },
  {
    id: 'nh_2',
    name: 'Subscription Approval Webhook',
    channel: 'Webhook',
    triggers: 'SUBSCRIPTION_NEW, SUBSCRIPTION_ACCEPTED, SUBSCRIPTION_CLOSED',
    enabled: true,
  },
  {
    id: 'nh_3',
    name: 'PQC Handshake & Rate-Limit Digest',
    channel: 'Email',
    triggers: 'RATE_LIMIT_429_BURST, PQC_FALLBACK_DETECTED',
    enabled: false,
  },
];

export const ApiAnalyticsAuditSection: React.FC<ApiAnalyticsAuditSectionProps> = ({
  mode,
  api,
  logs,
  auditEvents,
  storageMode = 'firestore',
  firebaseUser = null,
  readOnly = false,
  onUpdateApi,
  onRollbackRevision,
}) => {
  const [logSearch, setLogSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | '2xx' | '4xx' | '5xx'>('all');
  const [newPathMapping, setNewPathMapping] = useState('');
  const [alertName, setAlertName] = useState('');
  const [alertMetric, setAlertMetric] = useState<AlertRule['metric']>('LATENCY_P95_MS');
  const [alertThreshold, setAlertThreshold] = useState('> 120ms for 5m');
  const [alertChannel, setAlertChannel] = useState<AlertRule['channel']>('Webhook');
  const [notificationHooks, setNotificationHooks] = useState<NotificationHookItem[]>(
    DEFAULT_NOTIFICATION_HOOKS
  );

  // Real PostgreSQL + Prometheus state
  const isLivePostgres = storageMode === 'postgres' && Boolean(firebaseUser);
  const [realOverview, setRealOverview] = useState<AnalyticsOverviewPayload | null>(null);
  const [realLogs, setRealLogs] = useState<RealGatewayLogRow[]>([]);
  const [loadingReal, setLoadingReal] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [realError, setRealError] = useState<string | null>(null);

  const loadRealTelemetry = useCallback(async () => {
    if (!isLivePostgres || !firebaseUser) return;
    if (mode !== 'analytics_overview' && mode !== 'analytics_logs') return;
    setLoadingReal(true);
    setRealError(null);
    try {
      if (mode === 'analytics_overview') {
        const data = await pgFetchAnalyticsOverview(firebaseUser, api.id);
        setRealOverview(data);
      } else {
        const rows = await pgFetchAnalyticsLogs(firebaseUser, {
          serviceId: api.id,
          status: statusFilter,
          q: logSearch.trim(),
          limit: 100,
        });
        setRealLogs(rows);
      }
    } catch (err) {
      setRealError(err instanceof Error ? err.message : 'Failed to load live telemetry.');
    } finally {
      setLoadingReal(false);
    }
  }, [isLivePostgres, firebaseUser, mode, api.id, statusFilter, logSearch]);

  useEffect(() => {
    void loadRealTelemetry();
  }, [loadRealTelemetry]);

  useEffect(() => {
    if (!autoRefresh || !isLivePostgres) return;
    const id = window.setInterval(() => {
      void loadRealTelemetry();
    }, 10000);
    return () => window.clearInterval(id);
  }, [autoRefresh, isLivePostgres, loadRealTelemetry]);

  const apiLogs = useMemo(
    () => logs.filter((l) => l.apiId === api.id),
    [logs, api.id]
  );

  const apiAudits = useMemo(
    () => auditEvents.filter((ev) => !ev.apiId || ev.apiId === api.id),
    [auditEvents, api.id]
  );

  const filteredLogs = useMemo(() => {
    if (isLivePostgres) {
      return realLogs.map((r) => ({
        id: r.id,
        apiId: r.apiId,
        method: r.method as GatewayLogEntry['method'],
        path: r.path,
        status: r.status,
        latencyMs: r.latencyMs,
        entrypoint: r.entrypoint,
        pqcCipher: r.pqcCipher,
        upstreamNode: r.upstreamNode,
        timestamp: r.timestamp,
      }));
    }
    const q = logSearch.trim().toLowerCase();
    return apiLogs.filter((entry) => {
      if (statusFilter === '2xx' && (entry.status < 200 || entry.status >= 300)) return false;
      if (statusFilter === '4xx' && (entry.status < 400 || entry.status >= 500)) return false;
      if (statusFilter === '5xx' && entry.status < 500) return false;
      if (!q) return true;
      return (
        entry.path.toLowerCase().includes(q) ||
        entry.method.toLowerCase().includes(q) ||
        entry.entrypoint.toLowerCase().includes(q) ||
        entry.upstreamNode.toLowerCase().includes(q)
      );
    });
  }, [isLivePostgres, realLogs, apiLogs, logSearch, statusFilter]);

  const metrics = useMemo(() => {
    if (isLivePostgres && realOverview) {
      return {
        total: realOverview.totals.totalRequests,
        count2xx: realOverview.totals.ok2xx,
        count4xx: realOverview.totals.err4xx,
        count5xx: realOverview.totals.err5xx,
        avgLatency: realOverview.totals.totalRequests > 0 ? String(realOverview.totals.avgLatencyMs) : '—',
        p95: realOverview.totals.totalRequests > 0 ? String(realOverview.totals.p95LatencyMs) : '—',
      };
    }
    const total = apiLogs.length;
    const count2xx = apiLogs.filter((l) => l.status >= 200 && l.status < 300).length;
    const count4xx = apiLogs.filter((l) => l.status >= 400 && l.status < 500).length;
    const count5xx = apiLogs.filter((l) => l.status >= 500).length;
    const avgLatency =
      total > 0
        ? (apiLogs.reduce((acc, l) => acc + l.latencyMs, 0) / total).toFixed(1)
        : '—';
    const sortedLat = [...apiLogs].map((l) => l.latencyMs).sort((a, b) => a - b);
    const p95 =
      sortedLat.length > 0
        ? sortedLat[Math.min(sortedLat.length - 1, Math.floor(sortedLat.length * 0.95))].toFixed(1)
        : '—';
    return { total, count2xx, count4xx, count5xx, avgLatency, p95 };
  }, [isLivePostgres, realOverview, apiLogs]);

  const handleAddPathMapping = (e: React.FormEvent) => {
    e.preventDefault();
    if (readOnly) return;
    const cleaned = newPathMapping.trim();
    if (!cleaned) return;
    const normalized = cleaned.startsWith('/') ? cleaned : `/${cleaned}`;
    if (api.pathMappings.includes(normalized)) return;
    onUpdateApi(
      api.id,
      (curr) => ({ ...curr, pathMappings: [...curr.pathMappings, normalized] }),
      `Added analytics path mapping "${normalized}"`
    );
    setNewPathMapping('');
  };

  const handleRemovePathMapping = (mapping: string) => {
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        pathMappings: curr.pathMappings.filter((p) => p !== mapping),
      }),
      `Removed analytics path mapping "${mapping}"`
    );
  };

  const handleAddAlert = (e: React.FormEvent) => {
    e.preventDefault();
    if (!alertName.trim()) return;
    const rule: AlertRule = {
      id: `alt_${Date.now().toString(36)}`,
      name: alertName.trim(),
      metric: alertMetric,
      threshold: alertThreshold.trim() || '> 100ms',
      channel: alertChannel,
      enabled: true,
    };
    onUpdateApi(
      api.id,
      (curr) => ({ ...curr, alerts: [...curr.alerts, rule] }),
      `Created alert rule "${rule.name}"`
    );
    setAlertName('');
  };

  const handleToggleAlert = (alertId: string) => {
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        alerts: curr.alerts.map((a) =>
          a.id === alertId ? { ...a, enabled: !a.enabled } : a
        ),
      }),
      'Updated alert rule state'
    );
  };

  const handleDeleteAlert = (alertId: string) => {
    onUpdateApi(
      api.id,
      (curr) => ({ ...curr, alerts: curr.alerts.filter((a) => a.id !== alertId) }),
      'Removed alert rule'
    );
  };

  if (mode === 'analytics_overview') {
    const pct2xx = metrics.total > 0 ? Math.round((metrics.count2xx / metrics.total) * 100) : 0;
    const pct4xx = metrics.total > 0 ? Math.round((metrics.count4xx / metrics.total) * 100) : 0;
    const pct5xx = metrics.total > 0 ? Math.round((metrics.count5xx / metrics.total) * 100) : 0;

    return (
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs">
            <span
              className={`font-mono px-2 py-1 rounded border ${
                isLivePostgres
                  ? realOverview?.gatewayReachable
                    ? 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-800 text-emerald-700 dark:text-emerald-300'
                    : 'bg-amber-50 dark:bg-amber-950/40 border-amber-200 dark:border-amber-800 text-amber-700 dark:text-amber-300'
                  : 'bg-slate-100 dark:bg-slate-800 border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300'
              }`}
            >
              {isLivePostgres
                ? realOverview?.gatewayReachable
                  ? `Live: PostgreSQL + Prometheus (${realOverview.adminStatus})`
                  : 'Live PostgreSQL (Rust admin unreachable)'
                : 'Preview mode (Firestore fallback)'}
            </span>
            {realOverview?.configChecksum && (
              <span className="text-[11px] font-mono text-slate-500">
                Checksum: {realOverview.configChecksum.slice(0, 12)}…
              </span>
            )}
          </div>
          {isLivePostgres && (
            <div className="flex items-center gap-2">
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400">
                <input
                  type="checkbox"
                  checked={autoRefresh}
                  onChange={(e) => setAutoRefresh(e.target.checked)}
                />
                Auto-refresh (10s)
              </label>
              <button
                type="button"
                disabled={loadingReal}
                onClick={() => void loadRealTelemetry()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loadingReal ? 'animate-spin' : ''}`} />
                Refresh
              </button>
            </div>
          )}
        </div>
        {realError && <p className="text-xs text-red-600 dark:text-red-400">{realError}</p>}

        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Captured Gateway Calls
            </p>
            <p className="mt-2 text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
              {metrics.total}
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {isLivePostgres ? 'Persisted in gateway_access_logs' : 'Synced from Developer Portal preview'}
            </p>
          </div>
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Avg / P95 Edge Latency
            </p>
            <p className="mt-2 text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
              {metrics.avgLatency === '—' ? '—' : `${metrics.avgLatency}ms`}{' '}
              <span className="text-sm font-normal text-slate-500">
                / {metrics.p95 === '—' ? '—' : `${metrics.p95}ms`}
              </span>
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {metrics.total > 0 ? 'Live gateway response timing' : 'No traffic recorded yet'}
            </p>
          </div>
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              2xx Success Rate
            </p>
            <p className="mt-2 text-2xl font-semibold text-emerald-700 dark:text-emerald-400 tabular-nums">
              {metrics.total > 0 ? `${pct2xx}%` : '—'}
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {metrics.count4xx} 4xx · {metrics.count5xx} 5xx
            </p>
          </div>
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Active Entrypoints
            </p>
            <p className="mt-2 text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
              {api.entrypoints.filter((e) => e.enabled).length} / {api.entrypoints.length}
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {api.pqcCipherSuite}
            </p>
          </div>
        </div>

        {isLivePostgres && realOverview && (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
              <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Prometheus Total</p>
              <p className="mt-1 text-lg font-semibold font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                {realOverview.prometheus.totalRequests}
              </p>
            </div>
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
              <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">429 Rate Limited</p>
              <p className="mt-1 text-lg font-semibold font-mono text-amber-600 dark:text-amber-400 tabular-nums">
                {realOverview.prometheus.rateLimitedTotal}
              </p>
            </div>
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
              <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Circuit Open</p>
              <p className="mt-1 text-lg font-semibold font-mono text-red-600 dark:text-red-400 tabular-nums">
                {realOverview.prometheus.circuitOpenTotal}
              </p>
            </div>
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
              <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Dropped Logs</p>
              <p className="mt-1 text-lg font-semibold font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                {realOverview.prometheus.droppedLogsTotal}
              </p>
            </div>
          </div>
        )}

        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                HTTP Status Distribution &amp; Route Throughput
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Real-time breakdown across mapped paths for <span className="font-mono">{api.contextPath}</span>.
              </p>
            </div>
            <span className="text-xs font-mono text-indigo-700 dark:text-indigo-400">
              Env: {api.environment.toUpperCase()}
            </span>
          </div>

          <div className="space-y-3">
            <div className="h-3 w-full rounded-full overflow-hidden bg-slate-100 dark:bg-slate-800 flex">
              <div
                style={{ width: `${pct2xx}%` }}
                className="bg-emerald-500 h-full transition-all"
                title={`2xx: ${pct2xx}%`}
              />
              <div
                style={{ width: `${pct4xx}%` }}
                className="bg-amber-500 h-full transition-all"
                title={`4xx: ${pct4xx}%`}
              />
              <div
                style={{ width: `${pct5xx}%` }}
                className="bg-red-500 h-full transition-all"
                title={`5xx: ${pct5xx}%`}
              />
            </div>
            <div className="flex flex-wrap gap-6 text-xs text-slate-600 dark:text-slate-400 tabular-nums">
              <span>2xx OK: {metrics.count2xx} ({pct2xx}%)</span>
              <span>4xx Client / Rate Limit: {metrics.count4xx} ({pct4xx}%)</span>
              <span>5xx Upstream / Policy: {metrics.count5xx} ({pct5xx}%)</span>
            </div>
          </div>

          <div className="border-t border-slate-200 dark:border-slate-800 pt-4">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-3">
              Mapped Paths Traffic Summary
            </h3>
            <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {api.routes.map((rt) => {
                const hitCount = apiLogs.filter((l) =>
                  l.path.includes(rt.upstreamPath.split('{')[0])
                ).length;
                return (
                  <div key={rt.id} className="py-2.5 flex items-center justify-between gap-4">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="font-mono font-semibold text-indigo-700 dark:text-indigo-400 w-12 shrink-0">
                        {rt.method}
                      </span>
                      <span className="font-mono text-slate-800 dark:text-slate-200 truncate">
                        {rt.gatewayPath}
                      </span>
                    </div>
                    <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400 shrink-0">
                      {hitCount} reqs
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        </section>
      </div>
    );
  }

  if (mode === 'analytics_logs') {
    return (
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              API Request Logs
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Live Pingora access logs — requests triggered from Documentation or Developers Portal appear immediately below.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2.5 pointer-events-none" />
              <input
                type="search"
                value={logSearch}
                onChange={(e) => setLogSearch(e.target.value)}
                placeholder="Search path, node, method..."
                aria-label="Filter API logs"
                className="pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-slate-950">
              {(['all', '2xx', '4xx', '5xx'] as const).map((bucket) => (
                <button
                  key={bucket}
                  type="button"
                  onClick={() => setStatusFilter(bucket)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                    statusFilter === bucket
                      ? 'bg-indigo-600 text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {bucket.toUpperCase()}
                </button>
              ))}
            </div>
            {isLivePostgres && (
              <button
                type="button"
                disabled={loadingReal}
                onClick={() => void loadRealTelemetry()}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-200 disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loadingReal ? 'animate-spin' : ''}`} />
                Refresh
              </button>
            )}
          </div>
        </div>
        {realError && <p className="px-6 pt-3 text-xs text-red-600 dark:text-red-400">{realError}</p>}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/60 dark:bg-slate-950/40">
                <th className="py-3 px-4">Time</th>
                <th className="py-3 px-3">Method &amp; Path</th>
                <th className="py-3 px-3">Status</th>
                <th className="py-3 px-3">Entrypoint</th>
                <th className="py-3 px-3">Upstream</th>
                <th className="py-3 px-3">PQC Cipher</th>
                <th className="py-3 px-4 text-right">Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 px-6 text-center text-slate-500 dark:text-slate-400">
                    No matching log entries. Execute a live call in Documentation or Developers Portal to record new traffic.
                  </td>
                </tr>
              ) : (
                filteredLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-4 font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {log.timestamp}
                    </td>
                    <td className="py-3 px-3 font-mono text-slate-900 dark:text-slate-100 max-w-[260px]">
                      <div className="truncate" title={`${log.method} ${log.path}`}>
                        <span className="font-semibold text-indigo-700 dark:text-indigo-400 mr-1.5">
                          {log.method}
                        </span>
                        {log.path}
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono tabular-nums font-semibold whitespace-nowrap">
                      <span
                        className={
                          log.status < 300
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : log.status < 500
                              ? 'text-amber-700 dark:text-amber-400'
                              : 'text-red-600 dark:text-red-400'
                        }
                      >
                        {log.status}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {log.entrypoint}
                    </td>
                    <td className="py-3 px-3 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {log.upstreamNode}
                    </td>
                    <td className="py-3 px-3 font-mono text-slate-600 dark:text-slate-400 max-w-[140px]">
                      <div className="truncate" title={log.pqcCipher}>
                        {log.pqcCipher}
                      </div>
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {log.latencyMs}ms
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    );
  }

  if (mode === 'analytics_paths') {
    return (
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Analytics Path Mappings
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Group dynamic URI parameters (e.g. <code className="font-mono">:transactionId</code>) into canonical buckets for Prometheus &amp; Gravitee metrics aggregation.
          </p>
        </div>

        {!readOnly && (
          <form onSubmit={handleAddPathMapping} className="flex flex-wrap gap-2">
            <input
              type="text"
              value={newPathMapping}
              onChange={(e) => setNewPathMapping(e.target.value)}
              placeholder="/v1/payments/:paymentId/refund"
              aria-label="New analytics path mapping"
              className="flex-1 min-w-[240px] px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors"
            >
              <Plus className="w-3.5 h-3.5" />
              Add Path Mapping
            </button>
          </form>
        )}

        <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
          {api.pathMappings.length === 0 ? (
            <p className="p-6 text-xs text-center text-slate-500 dark:text-slate-400">
              No custom path mappings configured.
            </p>
          ) : (
            api.pathMappings.map((mapping) => (
              <div
                key={mapping}
                className="px-4 py-3 flex items-center justify-between gap-3 text-xs"
              >
                <span className="font-mono text-slate-800 dark:text-slate-200">{mapping}</span>
                {!readOnly && (
                  <button
                    type="button"
                    onClick={() => handleRemovePathMapping(mapping)}
                    aria-label={`Remove path mapping ${mapping}`}
                    className="p-1.5 rounded-md text-slate-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      </section>
    );
  }

  if (mode === 'analytics_alerts') {
    return (
      <div className="space-y-6">
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              API Alert Rules
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Trigger automated alerts when Pingora edge latency, 5xx errors, or 429 rate-limit hits exceed SLO thresholds.
            </p>
          </div>

          {!readOnly && (
            <form
              onSubmit={handleAddAlert}
              className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 rounded-lg p-4"
            >
              <div className="md:col-span-4">
                <label htmlFor="alert-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Alert Name
                </label>
                <input
                  id="alert-name"
                  type="text"
                  value={alertName}
                  onChange={(e) => setAlertName(e.target.value)}
                  placeholder="e.g. P95 Latency Breach"
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="md:col-span-3">
                <label htmlFor="alert-metric" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Metric
                </label>
                <select
                  id="alert-metric"
                  value={alertMetric}
                  onChange={(e) => setAlertMetric(e.target.value as AlertRule['metric'])}
                  className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                >
                  <option value="LATENCY_P95_MS">P95 Latency (ms)</option>
                  <option value="ERROR_RATE_5XX">5xx Error Rate</option>
                  <option value="RATE_LIMIT_429">429 Rate Limit Hits</option>
                  <option value="UPSTREAM_DOWN">Upstream Unhealthy</option>
                </select>
              </div>
              <div className="md:col-span-2">
                <label htmlFor="alert-threshold" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Condition
                </label>
                <input
                  id="alert-threshold"
                  type="text"
                  value={alertThreshold}
                  onChange={(e) => setAlertThreshold(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="md:col-span-2">
                <label htmlFor="alert-channel" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Channel
                </label>
                <select
                  id="alert-channel"
                  value={alertChannel}
                  onChange={(e) => setAlertChannel(e.target.value as AlertRule['channel'])}
                  className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                >
                  <option value="Webhook">Webhook</option>
                  <option value="Slack">Slack</option>
                  <option value="Email">Email</option>
                </select>
              </div>
              <div className="md:col-span-1">
                <button
                  type="submit"
                  className="w-full px-3 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors"
                >
                  Add
                </button>
              </div>
            </form>
          )}

          <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-950/40">
                  <th className="py-3 px-4">Alert Rule</th>
                  <th className="py-3 px-4">Metric</th>
                  <th className="py-3 px-4">Threshold</th>
                  <th className="py-3 px-4">Channel</th>
                  <th className="py-3 px-4">Enabled</th>
                  {!readOnly && <th className="py-3 px-4 text-right">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {api.alerts.length === 0 ? (
                  <tr>
                    <td colSpan={readOnly ? 5 : 6} className="py-8 px-4 text-center text-slate-500 dark:text-slate-400">
                      No alert rules configured for this API yet.
                    </td>
                  </tr>
                ) : (
                  api.alerts.map((rule) => (
                    <tr key={rule.id}>
                      <td className="py-3 px-4 font-medium text-slate-900 dark:text-slate-100">
                        {rule.name}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-400">
                        {rule.metric}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-700 dark:text-slate-300">
                        {rule.threshold}
                      </td>
                      <td className="py-3 px-4 text-slate-700 dark:text-slate-300">{rule.channel}</td>
                      <td className="py-3 px-4">
                        <button
                          type="button"
                          role="switch"
                          aria-checked={rule.enabled}
                          aria-label={`Toggle alert ${rule.name}`}
                          disabled={readOnly}
                          onClick={() => !readOnly && handleToggleAlert(rule.id)}
                          className={`relative inline-flex h-5 w-9 shrink-0 rounded-full border-2 border-transparent transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
                            rule.enabled ? 'bg-indigo-600' : 'bg-slate-300 dark:bg-slate-700'
                          }`}
                        >
                          <span
                            className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-white shadow-xs transition-transform ${
                              rule.enabled ? 'translate-x-4' : 'translate-x-0'
                            }`}
                          />
                        </button>
                      </td>
                      {!readOnly && (
                        <td className="py-3 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => handleDeleteAlert(rule.id)}
                            aria-label={`Delete alert ${rule.name}`}
                            className="p-1.5 rounded-md text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      )}
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    );
  }

  if (mode === 'audit_history') {
    const deploymentEvents = apiAudits.filter((ev) => ev.category === 'DEPLOYMENT');
    const revisions = deploymentEvents.map((ev, idx) => ({
      id: ev.id,
      rev: `v${api.version} (rev-${deploymentEvents.length - idx})`,
      deployedAt: ev.timestamp,
      author: ev.actor,
      summary: ev.detail,
      current: idx === 0,
    }));

    return (
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
          <History className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Deployment History &amp; Rollback
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Immutable Pingora configuration snapshots recorded from live deployments.
            </p>
          </div>
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {revisions.length === 0 ? (
            <p className="px-6 py-10 text-xs text-center text-slate-500 dark:text-slate-400">
              No deployment revisions recorded for {api.name} yet.
            </p>
          ) : (
            revisions.map((item) => (
              <div
                key={item.id}
                className="px-6 py-4 flex flex-wrap items-center justify-between gap-4"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {item.rev}
                    </span>
                    {item.current && (
                      <span className="text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
                        Current Live Revision
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400">{item.summary}</p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-500">
                    {item.deployedAt} · {item.author}
                  </p>
                </div>
                {!item.current && !readOnly && (
                  <button
                    type="button"
                    onClick={() => onRollbackRevision(api.id, item.rev)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    Rollback to {item.rev}
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      </section>
    );
  }

  if (mode === 'audit_events') {
    const lifecycleEvents = apiAudits.filter(
      (e) => e.category === 'DEPLOYMENT' || e.category === 'PORTAL' || e.category === 'PROXY'
    );
    return (
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
          <Activity className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              API Lifecycle Events
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Start, stop, publish, and Pingora hot-reload events for {api.name}.
            </p>
          </div>
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {lifecycleEvents.length === 0 ? (
            <p className="px-6 py-10 text-xs text-center text-slate-500 dark:text-slate-400">
              No lifecycle events recorded yet for {api.name}.
            </p>
          ) : (
            lifecycleEvents.map((ev) => (
              <div key={ev.id} className="px-6 py-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="space-y-0.5">
                  <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                    {ev.event}
                  </p>
                  <p className="text-slate-600 dark:text-slate-400">{ev.detail}</p>
                </div>
                <div className="text-right text-slate-500 dark:text-slate-400 font-mono">
                  <div>{ev.timestamp}</div>
                  <div>{ev.actor}</div>
                </div>
              </div>
            ))
          )}
        </div>
      </section>
    );
  }

  if (mode === 'notifications') {
    return (
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
          <Bell className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              API Notifications &amp; Portal Hooks
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Subscribe teams, developer portal users, and webhook endpoints to lifecycle and security events.
            </p>
          </div>
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {notificationHooks.map((hook) => (
            <div
              key={hook.id}
              className="px-6 py-4 flex items-center justify-between gap-4 text-xs"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="font-medium text-sm text-slate-900 dark:text-slate-100">
                    {hook.name}
                  </span>
                  <span className="font-mono text-[11px] text-indigo-700 dark:text-indigo-400">
                    {hook.channel}
                  </span>
                </div>
                <p className="font-mono text-slate-500 dark:text-slate-400">{hook.triggers}</p>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={hook.enabled}
                aria-label={`Toggle ${hook.name}`}
                disabled={readOnly}
                onClick={() =>
                  !readOnly &&
                  setNotificationHooks((prev) =>
                    prev.map((h) => (h.id === hook.id ? { ...h, enabled: !h.enabled } : h))
                  )
                }
                className={`relative inline-flex h-5 w-9 shrink-0 rounded-full border-2 border-transparent transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
                  hook.enabled ? 'bg-indigo-600' : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span
                  className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-white shadow-xs transition-transform ${
                    hook.enabled ? 'translate-x-4' : 'translate-x-0'
                  }`}
                />
              </button>
            </div>
          ))}
        </div>
      </section>
    );
  }

  // Default: audit_log
  return (
    <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
      <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              API Audit Trail
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Every entrypoint toggle, CORS rule, plan change, and policy mutation recorded chronologically.
            </p>
          </div>
        </div>
        <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
          {apiAudits.length} records
        </span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-950/40">
              <th className="py-3 px-6">Timestamp</th>
              <th className="py-3 px-4">Actor</th>
              <th className="py-3 px-4">Event</th>
              <th className="py-3 px-4">Category</th>
              <th className="py-3 px-6">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
            {apiAudits.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-10 px-6 text-center text-slate-500 dark:text-slate-400">
                  No audit events recorded yet for this API.
                </td>
              </tr>
            ) : (
              apiAudits.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-3 px-6 font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    <span className="inline-flex items-center gap-1.5">
                      <Clock className="w-3 h-3" />
                      {ev.timestamp}
                    </span>
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {ev.actor}
                  </td>
                  <td className="py-3 px-4 font-mono font-semibold text-indigo-700 dark:text-indigo-400 whitespace-nowrap">
                    {ev.event}
                  </td>
                  <td className="py-3 px-4 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    {ev.category}
                  </td>
                  <td className="py-3 px-6 text-slate-700 dark:text-slate-300">{ev.detail}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};
