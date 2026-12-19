import React, { useState } from 'react';
import { ArrowRight, Plus, Shield, Trash2, Users } from 'lucide-react';
import {
  ApiMember,
  ApiPlan,
  GatewayService,
} from '../types/gateway';

interface ApiDesignPlansSectionProps {
  mode: 'design' | 'portal_general' | 'portal_plans' | 'portal_access';
  api: GatewayService;
  readOnly?: boolean;
  onUpdateApi: (apiId: string, updater: (curr: GatewayService) => GatewayService, auditSummary?: string) => void;
  onOpenTrafficTools: () => void;
}

export const ApiDesignPlansSection: React.FC<ApiDesignPlansSectionProps> = ({
  mode,
  api,
  readOnly = false,
  onUpdateApi,
  onOpenTrafficTools,
}) => {
  // Plan creation form state
  const [planName, setPlanName] = useState('');
  const [planSecurity, setPlanSecurity] = useState<ApiPlan['securityType']>('OAUTH2');
  const [planValidation, setPlanValidation] = useState<ApiPlan['validation']>('AUTO');
  const [planRpm, setPlanRpm] = useState(600);
  const [planQuota, setPlanQuota] = useState(100000);

  // Member creation form state
  const [memberName, setMemberName] = useState('');
  const [memberEmail, setMemberEmail] = useState('');
  const [memberRole, setMemberRole] = useState<ApiMember['role']>('USER');
  const [memberType, setMemberType] = useState<ApiMember['type']>('USER');

  const handleCreatePlan = (e: React.FormEvent) => {
    e.preventDefault();
    if (readOnly) return;
    if (!planName.trim()) return;
    const created: ApiPlan = {
      id: `plan_${Date.now().toString(36)}`,
      name: planName.trim(),
      securityType: planSecurity,
      status: 'PUBLISHED',
      validation: planValidation,
      rateLimitRpm: Math.max(1, Number(planRpm) || 300),
      quotaPerDay: Math.max(100, Number(planQuota) || 50000),
      activeSubscriptions: 0,
      description: `${planSecurity} plan synced to Developer Portal and Pingora rate-limit bucket.`,
    };
    onUpdateApi(
      api.id,
      (curr) => ({ ...curr, plans: [...curr.plans, created] }),
      `Published API plan "${created.name}" (${created.securityType})`
    );
    setPlanName('');
  };

  const handleAddMember = (e: React.FormEvent) => {
    e.preventDefault();
    if (readOnly) return;
    if (!memberName.trim() || !memberEmail.trim()) return;
    const created: ApiMember = {
      id: `mem_${Date.now().toString(36)}`,
      name: memberName.trim(),
      email: memberEmail.trim(),
      role: memberRole,
      type: memberType,
    };
    onUpdateApi(
      api.id,
      (curr) => ({ ...curr, members: [...curr.members, created] }),
      `Granted ${created.role} access to ${created.email}`
    );
    setMemberName('');
    setMemberEmail('');
  };

  if (mode === 'design') {
    const requestSteps = api.policyFlow.filter((p) => p.phase === 'REQUEST');
    const responseSteps = api.policyFlow.filter((p) => p.phase === 'RESPONSE');

    return (
      <div className="space-y-6">
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Design — Policy Studio Flow
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Toggle request and response policies executed sequentially inside Pingora&apos;s <code className="font-mono">ProxyHttp</code> filter chain.
              </p>
            </div>
            <button
              type="button"
              onClick={onOpenTrafficTools}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              Open Live Converter &amp; LB Playground
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Request Phase */}
            <div className="border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
              <div className="px-4 py-3 bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-800 dark:text-slate-200">
                Request Phase (Client → Pingora → Upstream)
              </div>
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {requestSteps.map((step, idx) => (
                  <div key={step.id} className="px-4 py-3.5 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                        {idx + 1}. {step.policy}
                      </p>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                        {step.summary}
                      </p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={step.enabled}
                      aria-label={`Toggle ${step.policy} request policy`}
                      disabled={readOnly}
                      onClick={() =>
                        !readOnly &&
                        onUpdateApi(
                          api.id,
                          (curr) => ({
                            ...curr,
                            oauthRequired:
                              step.policy === 'OAuth2 / JWT' ? !step.enabled : curr.oauthRequired,
                            policyFlow: curr.policyFlow.map((item) =>
                              item.id === step.id ? { ...item, enabled: !item.enabled } : item
                            ),
                          }),
                          `${step.enabled ? 'Disabled' : 'Enabled'} ${step.policy} policy`
                        )
                      }
                      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
                        step.enabled ? 'bg-indigo-600' : 'bg-slate-300 dark:bg-slate-700'
                      }`}
                    >
                      <span
                        className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                          step.enabled ? 'translate-x-4.5' : 'translate-x-1'
                        }`}
                      />
                    </button>
                  </div>
                ))}
              </div>
            </div>

            {/* Response Phase */}
            <div className="border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
              <div className="px-4 py-3 bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-800 dark:text-slate-200">
                Response Phase (Upstream → Pingora → Client)
              </div>
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {responseSteps.map((step, idx) => (
                  <div key={step.id} className="px-4 py-3.5 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                        {idx + 1}. {step.policy}
                      </p>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                        {step.summary}
                      </p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={step.enabled}
                      aria-label={`Toggle ${step.policy} response policy`}
                      disabled={readOnly}
                      onClick={() =>
                        !readOnly &&
                        onUpdateApi(
                          api.id,
                          (curr) => ({
                            ...curr,
                            policyFlow: curr.policyFlow.map((item) =>
                              item.id === step.id ? { ...item, enabled: !item.enabled } : item
                            ),
                          }),
                          `${step.enabled ? 'Disabled' : 'Enabled'} ${step.policy} policy`
                        )
                      }
                      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
                        step.enabled ? 'bg-indigo-600' : 'bg-slate-300 dark:bg-slate-700'
                      }`}
                    >
                      <span
                        className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                          step.enabled ? 'translate-x-4.5' : 'translate-x-1'
                        }`}
                      />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>
      </div>
    );
  }

  if (mode === 'portal_general') {
    return (
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Portal — General Details &amp; Lifecycle
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Control how this API is listed and discovered in the Tenant Developers Portal.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label htmlFor="portal-api-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              API Name
            </label>
            <input
              id="portal-api-name"
              type="text"
              disabled={readOnly}
              value={api.name}
              onChange={(e) =>
                !readOnly && onUpdateApi(api.id, (curr) => ({ ...curr, name: e.target.value }))
              }
              className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-60"
            />
          </div>
          <div>
            <label htmlFor="portal-api-version" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Version
            </label>
            <input
              id="portal-api-version"
              type="text"
              disabled={readOnly}
              value={api.version}
              onChange={(e) =>
                !readOnly && onUpdateApi(api.id, (curr) => ({ ...curr, version: e.target.value }))
              }
              className="w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-60"
            />
          </div>
          <div className="md:col-span-2">
            <label htmlFor="portal-api-desc" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Portal Description
            </label>
            <textarea
              id="portal-api-desc"
              rows={3}
              disabled={readOnly}
              value={api.description}
              onChange={(e) =>
                !readOnly && onUpdateApi(api.id, (curr) => ({ ...curr, description: e.target.value }))
              }
              className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-60"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-4 border-t border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between p-4 rounded-lg border border-slate-200 dark:border-slate-800">
            <div>
              <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Portal Lifecycle
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Current: {api.lifecycleState}
              </p>
            </div>
            {!readOnly && (
              <button
                type="button"
                onClick={() =>
                  onUpdateApi(
                    api.id,
                    (curr) => ({
                      ...curr,
                      lifecycleState:
                        curr.lifecycleState === 'PUBLISHED' ? 'UNPUBLISHED' : 'PUBLISHED',
                    }),
                    `Changed portal lifecycle on ${api.name}`
                  )
                }
                className="px-3.5 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700"
              >
                {api.lifecycleState === 'PUBLISHED' ? 'Unpublish API' : 'Publish API'}
              </button>
            )}
          </div>

          <div className="flex items-center justify-between p-4 rounded-lg border border-slate-200 dark:border-slate-800">
            <div>
              <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Portal Visibility
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Current: {api.visibility}
              </p>
            </div>
            {!readOnly && (
              <button
                type="button"
                onClick={() =>
                  onUpdateApi(
                    api.id,
                    (curr) => ({
                      ...curr,
                      visibility: curr.visibility === 'PUBLIC' ? 'PRIVATE' : 'PUBLIC',
                    }),
                    `Toggled portal visibility on ${api.name}`
                  )
                }
                className="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                Make {api.visibility === 'PUBLIC' ? 'Private' : 'Public'}
              </button>
            )}
          </div>
        </div>
      </section>
    );
  }

  if (mode === 'portal_plans') {
    return (
      <div className="space-y-6">
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2.5">
            <Shield className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                API Plans &amp; Consumer Subscriptions
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Define Keyless, API Key, OAuth2, or JWT access tiers published to the Developers Portal.
              </p>
            </div>
          </div>

          {!readOnly && (
            <form
              onSubmit={handleCreatePlan}
              className="px-6 py-4 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
            >
              <div className="md:col-span-3">
                <label htmlFor="plan-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Plan Name
                </label>
                <input
                  id="plan-name"
                  type="text"
                  value={planName}
                  onChange={(e) => setPlanName(e.target.value)}
                  placeholder="e.g. Partner Gold OAuth2"
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="md:col-span-2">
                <label htmlFor="plan-sec" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Security
                </label>
                <select
                  id="plan-sec"
                  value={planSecurity}
                  onChange={(e) => setPlanSecurity(e.target.value as ApiPlan['securityType'])}
                  className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                >
                  <option value="OAUTH2">OAuth2</option>
                  <option value="JWT">JWT</option>
                  <option value="API_KEY">API Key</option>
                  <option value="KEY_LESS">Keyless</option>
                </select>
              </div>
              <div className="md:col-span-2">
                <label htmlFor="plan-val" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Approval
                </label>
                <select
                  id="plan-val"
                  value={planValidation}
                  onChange={(e) => setPlanValidation(e.target.value as ApiPlan['validation'])}
                  className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                >
                  <option value="AUTO">Auto-validate</option>
                  <option value="MANUAL">Manual review</option>
                </select>
              </div>
              <div className="md:col-span-2">
                <label htmlFor="plan-rpm" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Limit (RPM)
                </label>
                <input
                  id="plan-rpm"
                  type="number"
                  min={1}
                  value={planRpm}
                  onChange={(e) => setPlanRpm(Number(e.target.value))}
                  className="w-full px-2.5 py-2 text-xs font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="md:col-span-3">
                <button
                  type="submit"
                  className="w-full inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 whitespace-nowrap"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Add &amp; Publish Plan
                </button>
              </div>
            </form>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-6">Plan</th>
                  <th className="py-3 px-4">Security</th>
                  <th className="py-3 px-4">Rate / Daily Quota</th>
                  <th className="py-3 px-4 text-right">Subscriptions</th>
                  <th className="py-3 px-4">Status</th>
                  {!readOnly && <th className="py-3 px-6 text-right">Action</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {api.plans.length === 0 ? (
                  <tr>
                    <td colSpan={readOnly ? 5 : 6} className="py-10 px-6 text-center text-slate-500 dark:text-slate-400">
                      No plans configured yet.
                    </td>
                  </tr>
                ) : (
                  api.plans.map((plan) => (
                    <tr key={plan.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="py-3.5 px-6">
                        <div className="font-medium text-sm text-slate-900 dark:text-slate-100">
                          {plan.name}
                        </div>
                        <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                          {plan.validation === 'AUTO' ? 'Auto approval' : 'Manual approval'} · {plan.description}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 font-mono text-indigo-700 dark:text-indigo-400">
                        {plan.securityType}
                      </td>
                      <td className="py-3.5 px-4 font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {plan.rateLimitRpm} rpm · {plan.quotaPerDay.toLocaleString()}/day
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {plan.activeSubscriptions}
                      </td>
                      <td className="py-3.5 px-4 font-medium">
                        <span
                          className={
                            plan.status === 'PUBLISHED'
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-amber-700 dark:text-amber-400'
                          }
                        >
                          {plan.status}
                        </span>
                      </td>
                      {!readOnly && (
                        <td className="py-3.5 px-6 text-right">
                          <button
                            type="button"
                            onClick={() =>
                              onUpdateApi(
                                api.id,
                                (curr) => ({
                                  ...curr,
                                  plans: curr.plans.map((p) =>
                                    p.id === plan.id
                                      ? {
                                          ...p,
                                          status: p.status === 'PUBLISHED' ? 'DEPRECATED' : 'PUBLISHED',
                                        }
                                      : p
                                  ),
                                }),
                                `Updated plan status for "${plan.name}"`
                              )
                            }
                            className="text-indigo-700 dark:text-indigo-400 font-medium hover:underline"
                          >
                            {plan.status === 'PUBLISHED' ? 'Deprecate' : 'Re-publish'}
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

  // portal_access
  return (
    <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
      <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2.5">
        <Users className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            User &amp; Group Access (API RBAC)
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Assign fine-grained Primary Owner, Owner, Developer, or Reviewer permissions on this API.
          </p>
        </div>
      </div>

      {!readOnly && (
        <form
          onSubmit={handleAddMember}
          className="px-6 py-4 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
        >
          <div className="md:col-span-3">
            <label htmlFor="mem-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              User or Group Name
            </label>
            <input
              id="mem-name"
              type="text"
              value={memberName}
              onChange={(e) => setMemberName(e.target.value)}
              placeholder="e.g. Platform SRE Team"
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div className="md:col-span-3">
            <label htmlFor="mem-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Email / Group Alias
            </label>
            <input
              id="mem-email"
              type="email"
              value={memberEmail}
              onChange={(e) => setMemberEmail(e.target.value)}
              placeholder="sre@company.io"
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div className="md:col-span-2">
            <label htmlFor="mem-type" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Principal
            </label>
            <select
              id="mem-type"
              value={memberType}
              onChange={(e) => setMemberType(e.target.value as ApiMember['type'])}
              className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            >
              <option value="USER">User</option>
              <option value="GROUP">Group</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <label htmlFor="mem-role" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Role
            </label>
            <select
              id="mem-role"
              value={memberRole}
              onChange={(e) => setMemberRole(e.target.value as ApiMember['role'])}
              className="w-full px-2.5 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
            >
              <option value="OWNER">Owner</option>
              <option value="USER">User</option>
              <option value="REVIEWER">Reviewer</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <button
              type="submit"
              className="w-full px-3.5 py-2 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 whitespace-nowrap"
            >
              Add Access
            </button>
          </div>
        </form>
      )}

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
              <th className="py-3 px-6">Principal</th>
              <th className="py-3 px-4">Type</th>
              <th className="py-3 px-4">Role</th>
              {!readOnly && <th className="py-3 px-6 text-right">Action</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {api.members.length === 0 ? (
              <tr>
                <td colSpan={readOnly ? 3 : 4} className="py-10 px-6 text-center text-slate-500 dark:text-slate-400">
                  No additional members assigned to this API yet.
                </td>
              </tr>
            ) : (
              api.members.map((m) => (
                <tr key={m.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-3.5 px-6">
                    <div className="font-medium text-sm text-slate-900 dark:text-slate-100">{m.name}</div>
                    <div className="font-mono text-slate-500 dark:text-slate-400">{m.email}</div>
                  </td>
                  <td className="py-3.5 px-4 font-mono text-slate-600 dark:text-slate-400">{m.type}</td>
                  <td className="py-3.5 px-4 font-mono text-indigo-700 dark:text-indigo-400">{m.role}</td>
                  {!readOnly && (
                    <td className="py-3.5 px-6 text-right">
                      {m.role !== 'PRIMARY_OWNER' ? (
                        <button
                          type="button"
                          onClick={() =>
                            onUpdateApi(api.id, (curr) => ({
                              ...curr,
                              members: curr.members.filter((item) => item.id !== m.id),
                            }))
                          }
                          aria-label={`Remove member ${m.name}`}
                          className="text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                        >
                          <Trash2 className="w-4 h-4 inline" />
                        </button>
                      ) : (
                        <span className="text-slate-400">Protected</span>
                      )}
                    </td>
                  )}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};
