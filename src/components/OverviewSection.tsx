import React, { useState } from 'react';
import { ArrowRight, Plus, ShieldCheck } from 'lucide-react';
import { ActiveSection, GatewayService, PqcProfile, Tenant, UserRole } from '../types/gateway';
import { toSafeSlug } from '../utils/openapiParser';

interface OverviewSectionProps {
  role: UserRole;
  tenants: Tenant[];
  activeTenantId: string;
  services: GatewayService[];
  onSelectTenant: (tenantId: string) => void;
  onOpenTenantApis?: (tenantId: string) => void;
  onAddTenant: (tenant: Omit<Tenant, 'id' | 'ownerUid' | 'createdAtIso'>) => Promise<{ ok: boolean; error?: string }>;
  onNavigate: (section: ActiveSection) => void;
}

const PQC_LABELS: Record<PqcProfile, string> = {
  hybrid_x25519_mlkem768: 'Quantum-Safe Hybrid (Recommended)',
  strict_mlkem1024: 'Strict Quantum-Safe (High Security)',
  classical_fallback: 'Standard TLS 1.3',
};

export const OverviewSection: React.FC<OverviewSectionProps> = ({
  role,
  tenants,
  activeTenantId,
  services,
  onSelectTenant,
  onOpenTenantApis,
  onAddTenant,
  onNavigate,
}) => {
  const [showTenantForm, setShowTenantForm] = useState(false);
  const [newName, setNewName] = useState('');
  const [newPlan, setNewPlan] = useState<Tenant['plan']>('growth');
  const [newPqc, setNewPqc] = useState<PqcProfile>('hybrid_x25519_mlkem768');
  const [newRpm, setNewRpm] = useState(600);
  const [savingTenant, setSavingTenant] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const isAdmin = role === 'admin';
  const visibleServices =
    activeTenantId && activeTenantId !== 'all'
      ? services.filter((s) => s.tenantId === activeTenantId)
      : services;
  const totalRoutes = visibleServices.reduce((sum, s) => sum + s.routes.length, 0);
  const pqcProtectedCount = visibleServices.filter(
    (s) =>
      s.pqcCipherSuite.toUpperCase().includes('ML-KEM') ||
      s.pqcCipherSuite.toUpperCase().includes('MLKEM')
  ).length;
  const activeFilterTenant =
    activeTenantId && activeTenantId !== 'all'
      ? tenants.find((t) => t.id === activeTenantId)
      : undefined;

  const handleCreateTenant = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) {
      setFormError('Tenant organization name is required.');
      return;
    }
    setFormError(null);
    setSavingTenant(true);
    try {
      const rpmVal = Number.isFinite(Number(newRpm)) ? Math.max(10, Math.round(Number(newRpm))) : 600;
      const result = await onAddTenant({
        name: newName.trim(),
        slug: toSafeSlug(newName, 'tenant'),
        plan: newPlan,
        status: 'active',
        pqcProfile: newPqc,
        rateLimitRpm: rpmVal,
      });
      if (result.ok) {
        setNewName('');
        setShowTenantForm(false);
      } else {
        setFormError(result.error || 'Failed to save tenant to Firestore.');
      }
    } finally {
      setSavingTenant(false);
    }
  };

  return (
    <div className="space-y-8">
      {/* KPI Summary Strip */}
      <section aria-label="Gateway summary metrics" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Registered Tenants
          </p>
          <p className="mt-2 text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums truncate">
            {tenants.length}
          </p>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            {tenants.filter((t) => t.status === 'active').length} live simultaneously
            {activeFilterTenant ? ` · Filter: ${activeFilterTenant.slug}` : ' · Viewing all'}
          </p>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Published API Endpoints
          </p>
          <p className="mt-2 text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
            {totalRoutes}
          </p>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Across {visibleServices.length} connected backend services
          </p>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Quantum-Safe Encryption
          </p>
          <p className="mt-2 text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
            {visibleServices.length > 0
              ? `${Math.round((pqcProtectedCount / visibleServices.length) * 100)}%`
              : '—'}
          </p>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            {visibleServices.length > 0
              ? 'Post-quantum TLS protection active'
              : 'No services registered yet'}
          </p>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Gateway Runtime
          </p>
          <p className="mt-2 text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
            Active Engine
          </p>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Console :8130 · Gateway :8131
          </p>
        </div>
      </section>

      {/* Tenant Registry & Quick Actions */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-4 px-6 py-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Multi-Tenant Organizations
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Each tenant gets its own isolated URL prefix, access control, encryption profile, and interactive API documentation.
            </p>
          </div>
          <div className="flex items-center gap-2">
            {isAdmin && (
              <button
                type="button"
                onClick={() => setShowTenantForm((v) => !v)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
              >
                <Plus className="w-3.5 h-3.5" />
                Add Tenant
              </button>
            )}
            <button
              type="button"
              onClick={() => onNavigate('developer_portal')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900 hover:opacity-90 transition-opacity whitespace-nowrap shrink-0"
            >
              Open Tenant API Docs
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {showTenantForm && role === 'admin' && (
          <form
            onSubmit={handleCreateTenant}
            className="px-6 py-4 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-5 gap-3 items-end"
          >
            <div className="md:col-span-2">
              <label htmlFor="tenant-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Organization Name
              </label>
              <input
                id="tenant-name"
                type="text"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="e.g. Garuda Retail Cloud"
                className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>
            <div>
              <label htmlFor="tenant-plan" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Tier
              </label>
              <select
                id="tenant-plan"
                value={newPlan}
                onChange={(e) => setNewPlan(e.target.value as Tenant['plan'])}
                className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
              >
                <option value="starter">Starter</option>
                <option value="growth">Growth</option>
                <option value="enterprise">Enterprise</option>
              </select>
            </div>
            <div>
              <label htmlFor="tenant-pqc" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Encryption Level
              </label>
              <select
                id="tenant-pqc"
                value={newPqc}
                onChange={(e) => setNewPqc(e.target.value as PqcProfile)}
                className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
              >
                <option value="hybrid_x25519_mlkem768">Quantum-Safe Hybrid (Recommended)</option>
                <option value="strict_mlkem1024">Strict Quantum-Safe</option>
                <option value="classical_fallback">Standard TLS 1.3</option>
              </select>
            </div>
            <div className="flex gap-2">
              <div className="w-24">
                <label htmlFor="tenant-rpm" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Cap RPM
                </label>
                <input
                  id="tenant-rpm"
                  type="number"
                  min={10}
                  max={100000}
                  value={newRpm}
                  onChange={(e) => setNewRpm(Number(e.target.value))}
                  className="w-full px-2.5 py-2 text-sm font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={savingTenant}
                className="px-4 py-2 text-sm font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 transition-colors whitespace-nowrap disabled:opacity-50"
              >
                {savingTenant ? 'Saving...' : 'Create'}
              </button>
            </div>
            {formError && (
              <p className="md:col-span-5 text-xs text-red-600 dark:text-red-400">{formError}</p>
            )}
          </form>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-3 px-6">Tenant</th>
                <th className="py-3 px-4">Gateway Prefix</th>
                <th className="py-3 px-4">Quantum-Safe Profile</th>
                <th className="py-3 px-4 text-right">Services</th>
                <th className="py-3 px-4 text-right">Rate Cap</th>
                <th className="py-3 px-6 text-right">Portal</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
              {tenants.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-12 px-6 text-center">
                    <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                      No tenant organizations configured yet
                    </p>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                      {isAdmin
                        ? 'Click "Add Tenant" above to provision your first organization and begin importing OpenAPI services.'
                        : 'No organizations have been provisioned by an administrator yet.'}
                    </p>
                  </td>
                </tr>
              ) : (
                tenants.map((tenant) => {
                  const svcCount = services.filter((s) => s.tenantId === tenant.id).length;
                  const isSelected = tenant.id === activeTenantId;
                  return (
                    <tr
                      key={tenant.id}
                      className={`transition-colors ${
                        isSelected
                          ? 'bg-blue-50/50 dark:bg-blue-950/20'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-3.5 px-6">
                        <div className="font-medium text-slate-900 dark:text-slate-100">{tenant.name}</div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                          {tenant.plan} · {tenant.status}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs text-slate-700 dark:text-slate-300">
                        /t/{tenant.slug}/*
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-700 dark:text-slate-300">
                        <span className="inline-flex items-center gap-1.5">
                          <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                          {PQC_LABELS[tenant.pqcProfile]}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
                        {svcCount}
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
                        {tenant.rateLimitRpm.toLocaleString()} rpm
                      </td>
                      <td className="py-3.5 px-6 text-right">
                        <div className="inline-flex items-center gap-3">
                          <button
                            type="button"
                            onClick={() => {
                              if (onOpenTenantApis) {
                                onOpenTenantApis(tenant.id);
                              } else {
                                onSelectTenant(tenant.id);
                                onNavigate('apis');
                              }
                            }}
                            className="text-xs font-medium text-indigo-700 dark:text-indigo-400 hover:underline whitespace-nowrap"
                          >
                            Manage APIs
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              onSelectTenant(tenant.id);
                              onNavigate('developer_portal');
                            }}
                            className="text-xs font-medium text-slate-600 dark:text-slate-300 hover:underline whitespace-nowrap"
                          >
                            Docs
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
