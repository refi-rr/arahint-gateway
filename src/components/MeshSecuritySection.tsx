import React, { useMemo, useState } from 'react';
import { Copy, KeyRound, Network, Plus, ShieldAlert, ShieldCheck } from 'lucide-react';
import {
  GatewayService,
  OAuthClientRecord,
  PqcProfile,
  Tenant,
  UserRole,
} from '../types/gateway';

interface MeshSecuritySectionProps {
  role: UserRole;
  tenants: Tenant[];
  activeTenantId: string;
  services: GatewayService[];
  oauthClients: OAuthClientRecord[];
  onUpdateTenantPqc: (tenantId: string, pqcProfile: PqcProfile) => void;
  onUpdateServiceMesh: (
    serviceId: string,
    patch: Partial<Pick<GatewayService, 'meshMtlsEnabled' | 'oauthRequired' | 'canaryWeightPercent'>>
  ) => void;
  onCreateOAuthClient: (client: OAuthClientRecord) => void;
  onRevokeOAuthClient: (clientId: string) => void;
}

function generateSecureHex(bytesLen: number): string {
  const arr = new Uint8Array(bytesLen);
  window.crypto.getRandomValues(arr);
  return Array.from(arr)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export const MeshSecuritySection: React.FC<MeshSecuritySectionProps> = ({
  role,
  tenants,
  activeTenantId,
  services,
  oauthClients,
  onUpdateTenantPqc,
  onUpdateServiceMesh,
  onCreateOAuthClient,
  onRevokeOAuthClient,
}) => {
  const isAdmin = role === 'admin';
  const activeTenant = tenants.find((t) => t.id === activeTenantId) || tenants[0];
  const visibleServices = services;
  const visibleClients = oauthClients;

  const [meshSvcId, setMeshSvcId] = useState(visibleServices[0]?.id || '');
  const activeMeshSvc =
    visibleServices.find((s) => s.id === meshSvcId) || visibleServices[0];

  // New OAuth2 client form state
  const [clientName, setClientName] = useState('');
  const [clientScopes, setClientScopes] = useState('api:read, payments:write');
  const [oneTimeSecret, setOneTimeSecret] = useState<string | null>(null);
  const [clientError, setClientError] = useState<string | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);

  const handleIssueClient = (e: React.FormEvent) => {
    e.preventDefault();
    if (!clientName.trim() || !activeTenant) {
      setClientError('Client application name is required.');
      return;
    }
    setClientError(null);
    const publicId = `ag_cid_${activeTenant.slug.slice(0, 8)}_${generateSecureHex(4)}`;
    const ephemeralSecret = `ag_sec_${generateSecureHex(20)}`;
    const parsedScopes = clientScopes
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 12);

    const record: OAuthClientRecord = {
      id: `oauth_${Date.now().toString(36)}`,
      tenantId: activeTenant.id,
      ownerUid: 'current_user',
      name: clientName.trim(),
      clientIdPublic: publicId,
      secretPrefix: `${ephemeralSecret.slice(0, 11)}****`,
      grantTypes: ['client_credentials', 'authorization_code_pkce'],
      scopes: parsedScopes.length > 0 ? parsedScopes : ['api:read'],
      status: 'active',
      createdAtIso: new Date().toISOString(),
    };

    onCreateOAuthClient(record);
    setOneTimeSecret(ephemeralSecret);
    setClientName('');
    setCopiedSecret(false);
  };

  return (
    <div className="space-y-8">
      {/* 1. Quantum-Resistant Cryptography (Post-Quantum TLS) */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Quantum-Safe Encryption (Post-Quantum TLS)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Secures client-to-gateway and gateway-to-backend connections against future quantum decryption attacks.
              </p>
            </div>
          </div>

          {activeTenant && (
            <div className="flex items-center gap-2">
              <label htmlFor="pqc-profile-select" className="text-xs font-medium text-slate-600 dark:text-slate-400">
                {activeTenant.name} Profile:
              </label>
              <select
                id="pqc-profile-select"
                disabled={!isAdmin}
                value={activeTenant.pqcProfile}
                onChange={(e) =>
                  onUpdateTenantPqc(activeTenant.id, e.target.value as PqcProfile)
                }
                className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-60 disabled:cursor-not-allowed"
              >
                <option value="hybrid_x25519_mlkem768">Hybrid X25519 + ML-KEM-768 (Recommended)</option>
                <option value="strict_mlkem1024">Strict ML-KEM-1024 + ML-DSA-87 (CNSA 2.0)</option>
                <option value="classical_fallback">Classical X25519 Fallback</option>
              </select>
            </div>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-3 px-6">Cryptographic Layer</th>
                <th className="py-3 px-4">Algorithm Suite</th>
                <th className="py-3 px-4">NIST Standard</th>
                <th className="py-3 px-4">Rust Crate Implementation</th>
                <th className="py-3 px-6">Quantum Threat Mitigated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              <tr>
                <td className="py-3.5 px-6 font-medium text-slate-900 dark:text-slate-100">
                  TLS 1.3 Key Encapsulation
                </td>
                <td className="py-3.5 px-4 font-mono text-blue-700 dark:text-blue-400">
                  {activeTenant?.pqcProfile === 'strict_mlkem1024'
                    ? 'ML-KEM-1024 (Kyber1024)'
                    : 'X25519MLKEM768 Hybrid'}
                </td>
                <td className="py-3.5 px-4 text-slate-700 dark:text-slate-300">FIPS 203</td>
                <td className="py-3.5 px-4 font-mono text-slate-600 dark:text-slate-400">
                  rustls-post-quantum + aws-lc-rs
                </td>
                <td className="py-3.5 px-6 text-slate-700 dark:text-slate-300">
                  Shor&apos;s Algorithm / Store-Now-Decrypt-Later
                </td>
              </tr>
              <tr>
                <td className="py-3.5 px-6 font-medium text-slate-900 dark:text-slate-100">
                  mTLS &amp; OAuth2 JWT Signatures
                </td>
                <td className="py-3.5 px-4 font-mono text-blue-700 dark:text-blue-400">
                  {activeTenant?.pqcProfile === 'strict_mlkem1024'
                    ? 'ML-DSA-87 (Dilithium5)'
                    : 'ML-DSA-65 (Dilithium3)'}
                </td>
                <td className="py-3.5 px-4 text-slate-700 dark:text-slate-300">FIPS 204</td>
                <td className="py-3.5 px-4 font-mono text-slate-600 dark:text-slate-400">
                  fips204 / pqcrypto-dilithium
                </td>
                <td className="py-3.5 px-6 text-slate-700 dark:text-slate-300">
                  Certificate &amp; JWT Forgery
                </td>
              </tr>
              <tr>
                <td className="py-3.5 px-6 font-medium text-slate-900 dark:text-slate-100">
                  Symmetric Bulk Transport
                </td>
                <td className="py-3.5 px-4 font-mono text-blue-700 dark:text-blue-400">
                  TLS13_AES_256_GCM_SHA384
                </td>
                <td className="py-3.5 px-4 text-slate-700 dark:text-slate-300">FIPS 197 / 256-bit</td>
                <td className="py-3.5 px-4 font-mono text-slate-600 dark:text-slate-400">
                  aws-lc-rs AES-NI / ARMv8
                </td>
                <td className="py-3.5 px-6 text-slate-700 dark:text-slate-300">
                  Grover&apos;s Algorithm (128-bit post-quantum strength)
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      {/* 2. Service Mesh Topology & Canary Policy */}
      {activeMeshSvc && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-2.5">
              <Network className="w-4 h-4 text-blue-700 dark:text-blue-400" />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Backend Encryption &amp; Gradual Rollout (Canary)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Enforce mutual TLS between the gateway and backend servers, and gradually shift traffic to new versions.
                </p>
              </div>
            </div>

            <select
              aria-label="Select service for Service Mesh policy"
              value={activeMeshSvc.id}
              onChange={(e) => setMeshSvcId(e.target.value)}
              className="px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            >
              {visibleServices.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
          </div>

          <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
            {/* Clean Architectural SVG Mesh Diagram */}
            <div className="lg:col-span-7 bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 rounded-xl p-4 overflow-x-auto">
              <svg
                viewBox="0 0 676 200"
                className="w-full h-auto min-w-[480px]"
                role="img"
                aria-label={`Service Mesh routing diagram for ${activeMeshSvc.name}`}
              >
                {/* Edges */}
                <line x1="120" y1="100" x2="255" y2="100" stroke="#1d4ed8" strokeWidth="2" strokeDasharray="4 3" />
                <line
                  x1="395"
                  y1="90"
                  x2="492"
                  y2="55"
                  stroke={activeMeshSvc.meshMtlsEnabled ? '#059669' : '#64748b'}
                  strokeWidth="2.5"
                />
                <line
                  x1="395"
                  y1="110"
                  x2="492"
                  y2="145"
                  stroke={activeMeshSvc.canaryWeightPercent > 0 ? '#d97706' : '#cbd5e1'}
                  strokeWidth="2"
                  strokeDasharray={activeMeshSvc.canaryWeightPercent > 0 ? undefined : '4 4'}
                />

                {/* Client Node */}
                <rect x="16" y="70" width="104" height="60" rx="8" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.5" />
                <text x="68" y="96" textAnchor="middle" fontSize="11" fontWeight="600" fill="#0f172a">
                  API Client
                </text>
                <text x="68" y="114" textAnchor="middle" fontSize="9.5" fill="#475569">
                  TLS 1.3 PQC
                </text>

                {/* Edge Label */}
                <text x="188" y="88" textAnchor="middle" fontSize="9" fontWeight="600" fill="#1d4ed8">
                  X25519MLKEM768
                </text>

                {/* Pingora Gateway Node */}
                <rect x="255" y="62" width="140" height="76" rx="8" fill="#0f172a" stroke="#1d4ed8" strokeWidth="1.5" />
                <text x="325" y="91" textAnchor="middle" fontSize="11" fontWeight="600" fill="#ffffff">
                  Arahint Gateway Pingora
                </text>
                <text x="325" y="109" textAnchor="middle" fontSize="9.5" fill="#93c5fd">
                  {activeMeshSvc.meshMtlsEnabled ? 'SPIFFE mTLS Enforced' : 'Plain Upstream HTTP'}
                </text>
                <text x="325" y="124" textAnchor="middle" fontSize="9" fill="#cbd5e1">
                  OAuth2: {activeMeshSvc.oauthRequired ? 'Required' : 'Optional'}
                </text>

                {/* Primary Pool */}
                <rect x="492" y="24" width="168" height="62" rx="8" fill="#ffffff" stroke="#059669" strokeWidth="1.5" />
                <text x="576" y="50" textAnchor="middle" fontSize="11" fontWeight="600" fill="#0f172a">
                  Primary Pool ({100 - activeMeshSvc.canaryWeightPercent}%)
                </text>
                <text x="576" y="68" textAnchor="middle" fontSize="9.5" fill="#475569">
                  {(activeMeshSvc.slug.length > 16
                    ? `${activeMeshSvc.slug.slice(0, 15)}…`
                    : activeMeshSvc.slug)}{' '}
                  v{activeMeshSvc.version}
                </text>

                {/* Canary Pool */}
                <rect x="492" y="114" width="168" height="62" rx="8" fill="#ffffff" stroke="#d97706" strokeWidth="1.5" />
                <text x="576" y="140" textAnchor="middle" fontSize="11" fontWeight="600" fill="#0f172a">
                  Canary Pool ({activeMeshSvc.canaryWeightPercent}%)
                </text>
                <text x="576" y="158" textAnchor="middle" fontSize="9.5" fill="#475569">
                  {activeMeshSvc.canaryWeightPercent > 0 ? 'Shadow / Canary Active' : 'Standby (0%)'}
                </text>
              </svg>
            </div>

            {/* Mesh Controls */}
            <div className="lg:col-span-5 space-y-4">
              <div className="flex items-center justify-between py-2 border-b border-slate-200 dark:border-slate-800">
                <div>
                  <p className="text-xs font-medium text-slate-900 dark:text-slate-100">
                    Backend Mutual TLS (mTLS)
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400 font-mono truncate max-w-[240px]">
                    Verify backend server certificate for {activeMeshSvc.slug}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={!isAdmin}
                  onClick={() =>
                    onUpdateServiceMesh(activeMeshSvc.id, {
                      meshMtlsEnabled: !activeMeshSvc.meshMtlsEnabled,
                    })
                  }
                  className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
                    activeMeshSvc.meshMtlsEnabled
                      ? 'border-emerald-300 dark:border-emerald-800 text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/30'
                      : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {activeMeshSvc.meshMtlsEnabled ? 'Enforced' : 'Disabled'}
                </button>
              </div>

              <div className="flex items-center justify-between py-2 border-b border-slate-200 dark:border-slate-800">
                <div>
                  <p className="text-xs font-medium text-slate-900 dark:text-slate-100">
                    OAuth2 JWT Enforcement
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Require Bearer JWT verified via tenant JWKS
                  </p>
                </div>
                <button
                  type="button"
                  disabled={!isAdmin}
                  onClick={() =>
                    onUpdateServiceMesh(activeMeshSvc.id, {
                      oauthRequired: !activeMeshSvc.oauthRequired,
                    })
                  }
                  className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
                    activeMeshSvc.oauthRequired
                      ? 'border-blue-300 dark:border-blue-800 text-blue-700 dark:text-blue-400 bg-blue-50 dark:bg-blue-950/30'
                      : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {activeMeshSvc.oauthRequired ? 'Required' : 'Optional'}
                </button>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label
                    htmlFor="canary-weight-slider"
                    className="text-xs font-medium text-slate-900 dark:text-slate-100"
                  >
                    Canary Traffic Split
                  </label>
                  <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
                    {100 - activeMeshSvc.canaryWeightPercent}% Primary / {activeMeshSvc.canaryWeightPercent}% Canary
                  </span>
                </div>
                <input
                  id="canary-weight-slider"
                  type="range"
                  disabled={!isAdmin}
                  min={0}
                  max={50}
                  step={5}
                  value={activeMeshSvc.canaryWeightPercent}
                  onChange={(e) =>
                    onUpdateServiceMesh(activeMeshSvc.id, {
                      canaryWeightPercent: Number(e.target.value),
                    })
                  }
                  className="w-full accent-blue-700 disabled:opacity-60 disabled:cursor-not-allowed"
                />
              </div>
            </div>
          </div>
        </section>
      )}

      {/* 3. OAuth2 Client Registry */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2.5">
          <KeyRound className="w-4 h-4 text-blue-700 dark:text-blue-400" />
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              OAuth2 Applications &amp; Scope Grants
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Issue Client Credentials and PKCE credentials for tenant consumers. Secrets are displayed once and never persisted in plaintext.
            </p>
          </div>
        </div>

        {isAdmin && (
          <form
            onSubmit={handleIssueClient}
            className="px-6 py-4 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
          >
            <div className="md:col-span-4">
              <label htmlFor="oauth-app-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Application Name
              </label>
              <input
                id="oauth-app-name"
                type="text"
                disabled={!activeTenant}
                value={clientName}
                onChange={(e) => setClientName(e.target.value)}
                placeholder={activeTenant ? 'e.g. Partner Checkout SDK' : 'Create a tenant first'}
                className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 disabled:opacity-60"
              />
            </div>
            <div className="md:col-span-5">
              <label htmlFor="oauth-scopes" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Allowed Scopes (comma-separated)
              </label>
              <input
                id="oauth-scopes"
                type="text"
                disabled={!activeTenant}
                value={clientScopes}
                onChange={(e) => setClientScopes(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 disabled:opacity-60"
              />
            </div>
            <div className="md:col-span-3">
              <button
                type="submit"
                disabled={!activeTenant}
                className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 transition-colors whitespace-nowrap disabled:opacity-50"
              >
                <Plus className="w-3.5 h-3.5" />
                Issue OAuth2 Client
              </button>
            </div>
            {clientError && <p className="md:col-span-12 text-xs text-red-600 dark:text-red-400">{clientError}</p>}
            {oneTimeSecret && (
              <div className="md:col-span-12 flex flex-wrap items-center justify-between gap-3 p-3 rounded-lg border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30 text-xs">
                <div className="flex items-center gap-2 text-amber-900 dark:text-amber-200">
                  <ShieldAlert className="w-4 h-4 shrink-0" />
                  <span>
                    One-time Client Secret (copy now):{' '}
                    <code className="font-mono font-semibold">{oneTimeSecret}</code>
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard?.writeText(oneTimeSecret);
                    setCopiedSecret(true);
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-amber-400 dark:border-amber-700 text-amber-900 dark:text-amber-200 hover:bg-amber-100 dark:hover:bg-amber-900/40"
                >
                  <Copy className="w-3 h-3" />
                  {copiedSecret ? 'Copied' : 'Copy Secret'}
                </button>
              </div>
            )}
          </form>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-3 px-6">Application</th>
                <th className="py-3 px-4">Client ID</th>
                <th className="py-3 px-4">Secret Prefix</th>
                <th className="py-3 px-4">Scopes</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-6 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {visibleClients.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-10 px-6 text-center text-slate-500 dark:text-slate-400">
                    No OAuth2 client applications registered yet.
                  </td>
                </tr>
              ) : (
                visibleClients.map((client) => (
                  <tr key={client.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-6 font-medium text-slate-900 dark:text-slate-100">
                      {client.name}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-700 dark:text-slate-300">
                      {client.clientIdPublic}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-500 dark:text-slate-400">
                      {client.secretPrefix}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-400">
                      {client.scopes.join(', ')}
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={
                          client.status === 'active'
                            ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                            : 'text-red-600 dark:text-red-400 font-medium'
                        }
                      >
                        {client.status === 'active' ? 'Active' : 'Revoked'}
                      </span>
                    </td>
                    <td className="py-3 px-6 text-right">
                      {!isAdmin ? (
                        <span className="text-slate-400">Read-only</span>
                      ) : client.status === 'active' ? (
                        <button
                          type="button"
                          onClick={() => onRevokeOAuthClient(client.id)}
                          className="text-red-600 dark:text-red-400 font-medium hover:underline"
                        >
                          Revoke
                        </button>
                      ) : (
                        <span className="text-slate-400">Locked</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
