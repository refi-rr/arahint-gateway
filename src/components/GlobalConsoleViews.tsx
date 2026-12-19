import React, { useMemo, useState } from 'react';
import {
  Building2,
  Clock,
  MessageSquare,
  Plus,
  Send,
  ShieldCheck,
} from 'lucide-react';
import {
  AuditEventRecord,
  BroadcastMessage,
  EnvironmentId,
  PqcProfile,
  Tenant,
  UserRole,
} from '../types/gateway';
import { toSafeSlug } from '../utils/openapiParser';

interface GlobalConsoleViewsProps {
  mode: 'audit' | 'messages' | 'settings';
  environment: EnvironmentId;
  role: UserRole;
  tenants: Tenant[];
  activeTenantId: string;
  auditEvents: AuditEventRecord[];
  messages: BroadcastMessage[];
  onSendMessage: (msg: Omit<BroadcastMessage, 'id' | 'sentAt'>) => void;
  onUpdateTenantPqc: (tenantId: string, pqcProfile: PqcProfile) => void;
  onSelectTenant: (tenantId: string) => void;
  onAddTenant: (tenant: Omit<Tenant, 'id' | 'ownerUid' | 'createdAtIso'>) => void;
}

export const GlobalConsoleViews: React.FC<GlobalConsoleViewsProps> = ({
  mode,
  environment,
  role,
  tenants,
  activeTenantId,
  auditEvents,
  messages,
  onSendMessage,
  onUpdateTenantPqc,
  onSelectTenant,
  onAddTenant,
}) => {
  const isAdmin = role === 'admin';
  // Global Audit filter
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | AuditEventRecord['category']>('ALL');

  // Broadcast Message Composer
  const [msgTitle, setMsgTitle] = useState('');
  const [msgChannel, setMsgChannel] = useState<BroadcastMessage['channel']>('PORTAL_NOTIFICATION');
  const [msgAudience, setMsgAudience] = useState('All Tenant Subscribers (Prod)');
  const [msgBody, setMsgBody] = useState('');

  // Settings New Tenant Form
  const [newTenantName, setNewTenantName] = useState('');
  const [newTenantPlan, setNewTenantPlan] = useState<Tenant['plan']>('enterprise');
  const [newTenantPqc, setNewTenantPqc] = useState<PqcProfile>('hybrid_x25519_mlkem768');
  const [newTenantRpm, setNewTenantRpm] = useState(1200);

  const filteredAudit = useMemo(() => {
    return auditEvents.filter((ev) => {
      if (categoryFilter !== 'ALL' && ev.category !== categoryFilter) return false;
      return true;
    });
  }, [auditEvents, categoryFilter]);

  const handleBroadcast = (e: React.FormEvent) => {
    e.preventDefault();
    if (!msgTitle.trim() || !msgBody.trim()) return;
    onSendMessage({
      title: msgTitle.trim(),
      channel: msgChannel,
      audience: msgAudience,
      body: msgBody.trim(),
    });
    setMsgTitle('');
    setMsgBody('');
  };

  const handleCreateTenant = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTenantName.trim()) return;
    onAddTenant({
      name: newTenantName.trim(),
      slug: toSafeSlug(newTenantName, 'tenant'),
      plan: newTenantPlan,
      status: 'active',
      pqcProfile: newTenantPqc,
      rateLimitRpm: Math.max(10, Number(newTenantRpm) || 1200),
    });
    setNewTenantName('');
  };

  if (mode === 'audit') {
    return (
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Organization Audit Log
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Cross-API compliance &amp; change audit ledger for environment <span className="font-mono uppercase">{environment}</span>.
            </p>
          </div>
          <div className="inline-flex flex-wrap rounded-lg border border-slate-200 dark:border-slate-700 p-0.5 bg-slate-50 dark:bg-slate-950">
            {(['ALL', 'PROXY', 'PLAN', 'SECURITY', 'DEPLOYMENT', 'PORTAL'] as const).map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategoryFilter(cat)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                  categoryFilter === cat
                    ? 'bg-indigo-600 text-white'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-950/40">
                <th className="py-3 px-6">Time</th>
                <th className="py-3 px-4">API</th>
                <th className="py-3 px-4">Event</th>
                <th className="py-3 px-4">Category</th>
                <th className="py-3 px-4">Actor</th>
                <th className="py-3 px-6">Change Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {filteredAudit.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-12 px-6 text-center text-slate-500 dark:text-slate-400">
                    No audit events recorded yet. Administrative actions will appear here chronologically.
                  </td>
                </tr>
              ) : (
                filteredAudit.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-6 font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5">
                        <Clock className="w-3 h-3" />
                        {ev.timestamp}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {ev.apiName || 'Organization'}
                    </td>
                    <td className="py-3 px-4 font-mono font-semibold text-indigo-700 dark:text-indigo-400 whitespace-nowrap">
                      {ev.event}
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {ev.category}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {ev.actor}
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
  }

  if (mode === 'messages') {
    return (
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {isAdmin && (
          <section className="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-2">
              <MessageSquare className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Broadcast Message
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Notify API consumers on the Developers Portal, Webhook listeners, or email lists.
                </p>
              </div>
            </div>

            <form onSubmit={handleBroadcast} className="space-y-3.5">
              <div>
                <label htmlFor="msg-title" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Subject
                </label>
                <input
                  id="msg-title"
                  type="text"
                  value={msgTitle}
                  onChange={(e) => setMsgTitle(e.target.value)}
                  placeholder="e.g. ML-KEM-768 PQC TLS Upgrade Complete"
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label htmlFor="msg-channel" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Channel
                  </label>
                  <select
                    id="msg-channel"
                    value={msgChannel}
                    onChange={(e) => setMsgChannel(e.target.value as BroadcastMessage['channel'])}
                    className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value="PORTAL_NOTIFICATION">Portal Notification</option>
                    <option value="WEBHOOK">Webhook Callback</option>
                    <option value="EMAIL">Email Dispatch</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="msg-audience" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Target Audience
                  </label>
                  <select
                    id="msg-audience"
                    value={msgAudience}
                    onChange={(e) => setMsgAudience(e.target.value)}
                    className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value="All Tenant Subscribers (Prod)">All Tenant Subscribers (Prod)</option>
                    {tenants.map((t) => (
                      <option key={t.id} value={`${t.name} Subscribers`}>
                        {t.name} Subscribers
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label htmlFor="msg-body" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Message Content
                </label>
                <textarea
                  id="msg-body"
                  rows={4}
                  value={msgBody}
                  onChange={(e) => setMsgBody(e.target.value)}
                  placeholder="Write release notes, maintenance windows, or breaking change notices..."
                  className="w-full p-3 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>

              <button
                type="submit"
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors"
              >
                <Send className="w-3.5 h-3.5" />
                Send Broadcast
              </button>
            </form>
          </section>
        )}

        <section
          className={`${
            isAdmin ? 'lg:col-span-7' : 'lg:col-span-12'
          } bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden`}
        >
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Sent Broadcast History
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Recent platform announcements pushed across tenants.
            </p>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {messages.length === 0 ? (
              <div className="p-10 text-center text-xs text-slate-500 dark:text-slate-400">
                No broadcast messages have been sent yet.
              </div>
            ) : (
              messages.map((m) => (
                <div key={m.id} className="p-5 space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {m.title}
                    </h3>
                    <span className="font-mono text-[11px] text-indigo-700 dark:text-indigo-400">
                      {m.channel} · {m.sentAt}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    {m.body}
                  </p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-500">
                    Audience: {m.audience}
                  </p>
                </div>
              ))
            )}
          </div>
        </section>
      </div>
    );
  }

  // Settings & Organization
  return (
    <div className="space-y-6">
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <Building2 className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Organization &amp; Access Policy
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Role is enforced server-side from Firebase Authentication and Firestore security rules.
              </p>
            </div>
          </div>

          <span
            className={`px-3 py-1.5 text-xs font-mono font-semibold rounded-lg border ${
              isAdmin
                ? 'border-indigo-200 dark:border-indigo-800 bg-indigo-50 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300'
                : 'border-amber-200 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 text-amber-800 dark:text-amber-300'
            }`}
          >
            {isAdmin ? 'ADMIN · FULL ACCESS' : 'GOOGLE SSO · READ-ONLY'}
          </span>
        </div>

        <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-950/40">
                <th className="py-3 px-4">Tenant Organization</th>
                <th className="py-3 px-4">Prefix</th>
                <th className="py-3 px-4">Quantum-Safe TLS Policy (FIPS 203/204)</th>
                <th className="py-3 px-4 text-right">Scope</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {tenants.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-10 px-4 text-center text-slate-500 dark:text-slate-400">
                    No tenants registered yet.
                  </td>
                </tr>
              ) : (
                tenants.map((t) => (
                  <tr key={t.id}>
                    <td className="py-3 px-4">
                      <div className="font-medium text-slate-900 dark:text-slate-100">{t.name}</div>
                      <div className="text-slate-500 dark:text-slate-400">
                        {t.plan} · {t.rateLimitRpm.toLocaleString()} rpm cap
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-400">
                      /t/{t.slug}/*
                    </td>
                    <td className="py-3 px-4">
                      <div className="inline-flex items-center gap-2">
                        <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                        <select
                          aria-label={`Quantum TLS profile for ${t.name}`}
                          disabled={!isAdmin}
                          value={t.pqcProfile}
                          onChange={(e) => onUpdateTenantPqc(t.id, e.target.value as PqcProfile)}
                          className="px-2.5 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-60 disabled:cursor-not-allowed"
                        >
                          <option value="hybrid_x25519_mlkem768">Hybrid X25519 + ML-KEM-768</option>
                          <option value="strict_mlkem1024">Strict ML-KEM-1024 + ML-DSA-87</option>
                          <option value="classical_fallback">TLS 1.3 Classical X25519</option>
                        </select>
                      </div>
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => onSelectTenant(t.id)}
                        className={`text-xs font-medium ${
                          activeTenantId === t.id
                            ? 'text-indigo-700 dark:text-indigo-400'
                            : 'text-slate-600 dark:text-slate-400 hover:underline'
                        }`}
                      >
                        {activeTenantId === t.id ? 'Active Scope' : 'Switch Scope'}
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {isAdmin && (
          <form
            onSubmit={handleCreateTenant}
            className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end pt-3 border-t border-slate-200 dark:border-slate-800"
          >
            <div className="md:col-span-4">
              <label htmlFor="settings-tenant-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Provision New Tenant
              </label>
              <input
                id="settings-tenant-name"
                type="text"
                value={newTenantName}
                onChange={(e) => setNewTenantName(e.target.value)}
                placeholder="e.g. Sentosa Digital Bank"
                className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div className="md:col-span-2">
              <label htmlFor="settings-tenant-plan" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Plan
              </label>
              <select
                id="settings-tenant-plan"
                value={newTenantPlan}
                onChange={(e) => setNewTenantPlan(e.target.value as Tenant['plan'])}
                className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              >
                <option value="starter">Starter</option>
                <option value="growth">Growth</option>
                <option value="enterprise">Enterprise</option>
              </select>
            </div>
            <div className="md:col-span-3">
              <label htmlFor="settings-tenant-pqc" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                PQC TLS Default
              </label>
              <select
                id="settings-tenant-pqc"
                value={newTenantPqc}
                onChange={(e) => setNewTenantPqc(e.target.value as PqcProfile)}
                className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              >
                <option value="hybrid_x25519_mlkem768">Hybrid ML-KEM-768</option>
                <option value="strict_mlkem1024">Strict ML-KEM-1024</option>
                <option value="classical_fallback">Classical X25519</option>
              </select>
            </div>
            <div className="md:col-span-1">
              <label htmlFor="settings-tenant-rpm" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                RPM
              </label>
              <input
                id="settings-tenant-rpm"
                type="number"
                min={10}
                value={newTenantRpm}
                onChange={(e) => setNewTenantRpm(Number(e.target.value))}
                className="w-full px-2 py-2 text-xs font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div className="md:col-span-2">
              <button
                type="submit"
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors"
              >
                <Plus className="w-3.5 h-3.5" />
                Add Tenant
              </button>
            </div>
          </form>
        )}
      </section>
    </div>
  );
};
