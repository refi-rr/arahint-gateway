import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, FileText, X } from 'lucide-react';
import { GatewayService, Tenant } from '../types/gateway';
import {
  generateIntegrationMarkdown,
  triggerMarkdownDownload,
} from '../utils/integrationMarkdownGenerator';

interface IntegrationMarkdownModalProps {
  open: boolean;
  onClose: () => void;
  api: GatewayService;
  tenant: Tenant;
  allTenantServices?: GatewayService[];
  gatewayBaseUrl?: string;
}

export const IntegrationMarkdownModal: React.FC<IntegrationMarkdownModalProps> = ({
  open,
  onClose,
  api,
  tenant,
  allTenantServices = [],
  gatewayBaseUrl = 'https://api-gateway.arahint.id',
}) => {
  const [scopeMode, setScopeMode] = useState<'single' | 'all'>('single');
  const [copied, setCopied] = useState(false);

  const markdown = useMemo(
    () =>
      generateIntegrationMarkdown(api, tenant, {
        includeAllTenantApis: scopeMode === 'all',
        allTenantServices,
        gatewayBaseHost: gatewayBaseUrl,
      }),
    [api, tenant, scopeMode, allTenantServices, gatewayBaseUrl]
  );

  if (!open) return null;

  const filename =
    scopeMode === 'all'
      ? `aegisgate-${tenant.slug}-all-apis-integration.md`
      : `aegisgate-${api.slug}-integration.md`;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/60"
      role="dialog"
      aria-modal="true"
      aria-label="Auto-Generated Integration Guide (.md)"
    >
      <div className="w-full max-w-4xl max-h-[90vh] bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-2xl flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-start justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <FileText className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
              Auto-Generated Integration Guide (.md)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Ready to drop into a backend repository or feed directly to an AI coding agent / external system so it can adapt endpoints, headers, auth plans, and payload formats automatically.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close integration guide modal"
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Scope Switcher & Actions */}
        <div className="px-6 py-3 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                setScopeMode('single');
                setCopied(false);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors ${
                scopeMode === 'single'
                  ? 'bg-indigo-600 text-white'
                  : 'bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300'
              }`}
            >
              This API ({api.name})
            </button>
            {allTenantServices.length > 1 && (
              <button
                type="button"
                onClick={() => {
                  setScopeMode('all');
                  setCopied(false);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors ${
                  scopeMode === 'all'
                    ? 'bg-indigo-600 text-white'
                    : 'bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300'
                }`}
              >
                All {tenant.name} APIs ({allTenantServices.length})
              </button>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard?.writeText(markdown);
                setCopied(true);
                window.setTimeout(() => setCopied(false), 2000);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied Markdown' : 'Copy .md'}
            </button>
            <button
              type="button"
              onClick={() => triggerMarkdownDownload(filename, markdown)}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              Download {filename}
            </button>
          </div>
        </div>

        {/* Live Generated Markdown Preview */}
        <div className="flex-1 overflow-auto p-6 bg-slate-950">
          <pre
            data-testid="integration-md-preview"
            className="text-xs font-mono text-slate-100 whitespace-pre-wrap leading-relaxed"
          >
            {markdown}
          </pre>
        </div>
      </div>
    </div>
  );
};
