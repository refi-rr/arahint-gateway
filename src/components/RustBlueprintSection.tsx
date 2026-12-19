import React, { useMemo, useState } from 'react';
import { Check, Copy, Database, Download, FileCode2, Server } from 'lucide-react';
import { RUST_BLUEPRINT_FILES } from '../data/seedData';
import { GatewayService, HostInfraConfig, Tenant } from '../types/gateway';
import {
  DEFAULT_HOST_INFRA_CONFIG,
  generateHostDockerComposeYaml,
  generateHostDockerRunScript,
  generatePingoraYaml,
} from '../utils/gatewayEngine';
import {
  generateIntegrationMarkdown,
  triggerMarkdownDownload,
} from '../utils/integrationMarkdownGenerator';

interface RustBlueprintSectionProps {
  tenants: Tenant[];
  services: GatewayService[];
}

export const RustBlueprintSection: React.FC<RustBlueprintSectionProps> = ({
  tenants,
  services,
}) => {
  const [activeTab, setActiveTab] = useState<string>('live_md');
  const [copied, setCopied] = useState(false);
  const [hostInfra, setHostInfra] = useState<HostInfraConfig>(DEFAULT_HOST_INFRA_CONFIG);

  const liveYaml = useMemo(
    () => generatePingoraYaml(tenants, services, hostInfra),
    [tenants, services, hostInfra]
  );

  const liveDockerCompose = useMemo(
    () => generateHostDockerComposeYaml(hostInfra),
    [hostInfra]
  );

  const liveDockerRun = useMemo(
    () => generateHostDockerRunScript(hostInfra),
    [hostInfra]
  );

  const liveIntegrationMd = useMemo(() => {
    const primaryTenant = tenants[0];
    const primaryService = services[0];
    if (!primaryTenant || !primaryService) return '# No active APIs configured yet.';
    return generateIntegrationMarkdown(primaryService, primaryTenant, {
      includeAllTenantApis: true,
      allTenantServices: services.filter((s) => s.tenantId === primaryTenant.id),
      hostInfra,
    });
  }, [tenants, services, hostInfra]);

  const currentFile =
    activeTab === 'live_md'
      ? {
          id: 'live_md',
          path: 'INTEGRATION_GUIDE.md (Live Auto-Generated)',
          role: 'Ready-to-use Markdown guide for AI coding agents, backend teams, and external integrating systems',
          content: liveIntegrationMd,
        }
      : activeTab === 'live_yaml'
        ? {
            id: 'live_yaml',
            path: 'config/gateway.yaml (Live Generated)',
            role: 'Auto-synced routing, policy, Host PostgreSQL, and Host Redis configuration',
            content: liveYaml,
          }
        : activeTab === 'docker_compose'
          ? {
              id: 'docker_compose',
              path: 'docker-compose.yml (FE :8130 + BE :8131 — Host PG/Redis External)',
              role: 'Runs only FE (8130) & BE (8131) containers while bridging directly to Host PostgreSQL & Host Redis',
              content: liveDockerCompose,
            }
          : activeTab === 'docker_run'
            ? {
                id: 'docker_run',
                path: 'docker-run-host.sh (Standalone Alternative)',
                role: 'Direct docker run commands connecting the Rust gateway container to existing Host PostgreSQL & Host Redis',
                content: liveDockerRun,
              }
            : RUST_BLUEPRINT_FILES.find((f) => f.id === activeTab) || RUST_BLUEPRINT_FILES[0];

  const handleCopy = () => {
    void navigator.clipboard?.writeText(currentFile.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownloadYaml = () => {
    const blob = new Blob([liveYaml], { type: 'text/yaml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'gateway.yaml';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Architecture Highlights */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Gateway Engine
          </p>
          <p className="mt-1.5 text-sm font-semibold text-slate-900 dark:text-slate-100">
            Rust (Cloudflare Pingora + Hyper)
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Built on proven Rust proxy libraries (<code className="font-mono">pingora-proxy</code> &amp; <code className="font-mono">rustls-post-quantum</code>) for high throughput and quantum-safe TLS.
          </p>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Existing Host Storage
          </p>
          <p className="mt-1.5 text-sm font-semibold text-slate-900 dark:text-slate-100">
            Host PostgreSQL + Host Redis
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Connects directly to PostgreSQL &amp; Redis already running on your host via <code className="font-mono">DATABASE_URL</code> and <code className="font-mono">REDIS_URL</code> (excluded from compose).
          </p>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Automated CI/CD &amp; Runtime
          </p>
          <p className="mt-1.5 text-sm font-semibold text-slate-900 dark:text-slate-100">
            GitHub Runner · FE :8130 · BE :8131
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Rust compiles on GitHub Actions Runners and publishes separate standalone containers for Dashboard (<code className="font-mono">8130</code>) and Gateway (<code className="font-mono">8131/8443</code>).
          </p>
        </div>
      </section>

      {/* Host PostgreSQL & Host Redis Connection Settings */}
      <section
        aria-label="Host PostgreSQL and Host Redis integration settings"
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Host PostgreSQL &amp; Host Redis Integration
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Adjust your existing host database and Redis endpoints below. Credentials stay strictly in server environment variables (<code className="font-mono">DATABASE_URL</code>, <code className="font-mono">REDIS_URL</code>) and are never saved in the browser.
            </p>
          </div>
          <span className="text-[11px] font-mono text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 px-2.5 py-1 rounded-md whitespace-nowrap">
            FE/BE Compose · External Host PG/Redis
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {/* Host PostgreSQL Card */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 p-4 space-y-3">
            <div className="flex items-center gap-2">
              <Database className="w-4 h-4 text-indigo-600 dark:text-indigo-400 shrink-0" />
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Existing Host PostgreSQL (Config, Plans, Hashed Keys, Audit)
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <div className="sm:col-span-2">
                <label htmlFor="host-pg-host" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Host Address
                </label>
                <input
                  id="host-pg-host"
                  type="text"
                  value={hostInfra.pgHost}
                  onChange={(e) => setHostInfra((prev) => ({ ...prev, pgHost: e.target.value }))}
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="host-pg-port" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Port
                </label>
                <input
                  id="host-pg-port"
                  type="number"
                  value={hostInfra.pgPort}
                  onChange={(e) =>
                    setHostInfra((prev) => ({ ...prev, pgPort: Math.max(1, Number(e.target.value) || 5432) }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <div>
                <label htmlFor="host-pg-db" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Database Name
                </label>
                <input
                  id="host-pg-db"
                  type="text"
                  value={hostInfra.pgDatabase}
                  onChange={(e) => setHostInfra((prev) => ({ ...prev, pgDatabase: e.target.value }))}
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="host-pg-ssl" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  SSL Mode
                </label>
                <select
                  id="host-pg-ssl"
                  value={hostInfra.pgSslMode}
                  onChange={(e) =>
                    setHostInfra((prev) => ({
                      ...prev,
                      pgSslMode: e.target.value as HostInfraConfig['pgSslMode'],
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                >
                  <option value="prefer">prefer</option>
                  <option value="require">require</option>
                  <option value="disable">disable</option>
                </select>
              </div>
              <div>
                <label htmlFor="host-pg-pool" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Max Pool
                </label>
                <input
                  id="host-pg-pool"
                  type="number"
                  min={2}
                  max={100}
                  value={hostInfra.pgMaxConnections}
                  onChange={(e) =>
                    setHostInfra((prev) => ({
                      ...prev,
                      pgMaxConnections: Math.max(2, Math.min(100, Number(e.target.value) || 20)),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>
          </div>

          {/* Host Redis Card */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 p-4 space-y-3">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Existing Host Redis (Distributed Rate Limiter &amp; Key Cache)
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <div className="sm:col-span-2">
                <label htmlFor="host-redis-host" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Host Address
                </label>
                <input
                  id="host-redis-host"
                  type="text"
                  value={hostInfra.redisHost}
                  onChange={(e) => setHostInfra((prev) => ({ ...prev, redisHost: e.target.value }))}
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="host-redis-port" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Port
                </label>
                <input
                  id="host-redis-port"
                  type="number"
                  value={hostInfra.redisPort}
                  onChange={(e) =>
                    setHostInfra((prev) => ({ ...prev, redisPort: Math.max(1, Number(e.target.value) || 6379) }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div>
                <label htmlFor="host-redis-db" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Redis DB Index
                </label>
                <input
                  id="host-redis-db"
                  type="number"
                  min={0}
                  max={15}
                  value={hostInfra.redisDb}
                  onChange={(e) =>
                    setHostInfra((prev) => ({
                      ...prev,
                      redisDb: Math.max(0, Math.min(15, Number(e.target.value) || 0)),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="host-redis-prefix" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Rate-Limit Key Prefix
                </label>
                <input
                  id="host-redis-prefix"
                  type="text"
                  value={hostInfra.redisKeyPrefix}
                  onChange={(e) => setHostInfra((prev) => ({ ...prev, redisKeyPrefix: e.target.value }))}
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Code, Live Markdown Integration Guide, Docker Run & Live YAML Inspector */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                setActiveTab('live_md');
                setCopied(false);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                activeTab === 'live_md'
                  ? 'bg-indigo-600 text-white'
                  : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
              }`}
            >
              INTEGRATION_GUIDE.md
            </button>
            <button
              type="button"
              onClick={() => {
                setActiveTab('docker_compose');
                setCopied(false);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                activeTab === 'docker_compose'
                  ? 'bg-indigo-600 text-white'
                  : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
              }`}
            >
              docker-compose.yml
            </button>
            <button
              type="button"
              onClick={() => {
                setActiveTab('docker_run');
                setCopied(false);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                activeTab === 'docker_run'
                  ? 'bg-indigo-600 text-white'
                  : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
              }`}
            >
              docker-run-host.sh
            </button>
            <button
              type="button"
              onClick={() => {
                setActiveTab('live_yaml');
                setCopied(false);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                activeTab === 'live_yaml'
                  ? 'bg-indigo-600 text-white'
                  : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
              }`}
            >
              Live gateway.yaml
            </button>
            {RUST_BLUEPRINT_FILES.map((file) => (
              <button
                key={file.id}
                type="button"
                onClick={() => {
                  setActiveTab(file.id);
                  setCopied(false);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                  activeTab === file.id
                    ? 'bg-indigo-600 text-white'
                    : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
                }`}
              >
                {file.path.split('/').pop()}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => triggerMarkdownDownload('INTEGRATION_GUIDE.md', liveIntegrationMd)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-indigo-200 dark:border-indigo-800 bg-indigo-50/70 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 hover:bg-indigo-100 dark:hover:bg-indigo-900/50 transition-colors whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              Export .md Guide
            </button>
            <button
              type="button"
              onClick={handleDownloadYaml}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              Export gateway.yaml
            </button>
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900 hover:opacity-90 transition-opacity whitespace-nowrap"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy File'}
            </button>
          </div>
        </div>

        <div className="px-4 sm:px-6 py-3 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center gap-1 sm:gap-2 text-xs">
          <div className="flex items-center gap-2 min-w-0">
            <FileCode2 className="w-4 h-4 text-slate-500 shrink-0" />
            <span className="font-mono font-medium text-slate-900 dark:text-slate-100 truncate">
              {currentFile.path}
            </span>
          </div>
          <span className="hidden sm:inline text-slate-400">·</span>
          <span className="text-slate-500 dark:text-slate-400">{currentFile.role}</span>
        </div>

        <pre
          data-testid="gateway-blueprint-code"
          className="p-6 text-xs font-mono bg-slate-950 text-slate-100 overflow-x-auto leading-relaxed max-h-[520px] whitespace-pre-wrap"
        >
          {currentFile.content}
        </pre>
      </section>
    </div>
  );
};
