import React, { useState } from 'react';
import { User } from 'firebase/auth';
import { Check, Copy, KeyRound, Network, Play, Plus, ShieldAlert, ShieldCheck } from 'lucide-react';
import {
  pgExchangeOAuthToken,
  pgRevokeOAuthToken,
  StorageMode,
} from '../lib/controlPlaneApi';
import {
  GatewayService,
  OAuthClientRecord,
  PqcProfile,
  Tenant,
  UserRole,
} from '../types/gateway';

interface MeshSecuritySectionProps {
  role: UserRole;
  storageMode?: StorageMode;
  firebaseUser?: User | null;
  gatewayBaseUrl?: string;
  tenants: Tenant[];
  activeTenantId: string;
  services: GatewayService[];
  oauthClients: OAuthClientRecord[];
  onUpdateTenantPqc: (tenantId: string, pqcProfile: PqcProfile) => void;
  onUpdateServiceMesh: (
    serviceId: string,
    patch: Partial<Pick<GatewayService, 'meshMtlsEnabled' | 'oauthRequired' | 'canaryWeightPercent'>>
  ) => void;
  onCreateOAuthClient: (payload: {
    tenantId: string;
    name: string;
    grantTypes: string[];
    scopes: string[];
  }) => Promise<{ client: OAuthClientRecord; clientSecret?: string } | null>;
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
  storageMode = 'firestore',
  firebaseUser = null,
  gatewayBaseUrl = 'https://api-gateway.arahint.id',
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
  const effectiveGatewayBase = gatewayBaseUrl.replace(/\/+$/, '');

  const [meshSvcId, setMeshSvcId] = useState(visibleServices[0]?.id || '');
  const activeMeshSvc =
    visibleServices.find((s) => s.id === meshSvcId) || visibleServices[0];

  // New OAuth2 client form state
  const [clientName, setClientName] = useState('');
  const [clientScopes, setClientScopes] = useState('api:read, payments:write');
  const [issuing, setIssuing] = useState(false);
  const [oneTimeCreds, setOneTimeCreds] = useState<{ clientId: string; secret: string } | null>(null);
  const [clientError, setClientError] = useState<string | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);

  // Real Token Exchange tester state
  const [testClientId, setTestClientId] = useState('');
  const [testClientSecret, setTestClientSecret] = useState('');
  const [testScope, setTestScope] = useState('');
  const [exchanging, setExchanging] = useState(false);
  const [tokenResult, setTokenResult] = useState<{
    accessToken: string;
    expiresIn: number;
    scope: string;
    tenantId: string;
    jti: string;
    synced: boolean;
  } | null>(null);
  const [tokenError, setTokenError] = useState<string | null>(null);
  const [copiedJwt, setCopiedJwt] = useState(false);
  const [revokeMsg, setRevokeMsg] = useState<string | null>(null);

  const handleIssueClient = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!clientName.trim() || !activeTenant) {
      setClientError('Client application name is required.');
      return;
    }
    setClientError(null);
    setIssuing(true);
    try {
      const parsedScopes = clientScopes
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .slice(0, 12);

      const created = await onCreateOAuthClient({
        tenantId: activeTenant.id,
        name: clientName.trim(),
        grantTypes: ['client_credentials'],
        scopes: parsedScopes.length > 0 ? parsedScopes : ['api:read'],
      });
      if (created?.client && created.clientSecret) {
        setOneTimeCreds({
          clientId: created.client.clientIdPublic,
          secret: created.clientSecret,
        });
        setTestClientId(created.client.clientIdPublic);
        setTestClientSecret(created.clientSecret);
        setTestScope(created.client.scopes.join(' '));
        setClientName('');
        setCopiedSecret(false);
      }
    } finally {
      setIssuing(false);
    }
  };

  const handleTestTokenExchange = async (e: React.FormEvent) => {
    e.preventDefault();
    setTokenError(null);
    setRevokeMsg(null);
    setTokenResult(null);
    if (!testClientId.trim() || !testClientSecret.trim()) {
      setTokenError('Client ID and Client Secret are required.');
      return;
    }
    setExchanging(true);
    try {
      const res = await pgExchangeOAuthToken({
        clientId: testClientId.trim(),
        clientSecret: testClientSecret.trim(),
        scope: testScope.trim(),
      });
      setTokenResult({
        accessToken: res.access_token,
        expiresIn: res.expires_in,
        scope: res.scope,
        tenantId: res.tenant_id,
        jti: res.jti,
        synced: Boolean(res.jwt_secret_synced),
      });
      setCopiedJwt(false);
    } catch (err) {
      setTokenError(err instanceof Error ? err.message : 'Token exchange failed.');
    } finally {
      setExchanging(false);
    }
  };

  const handleRevokeIssuedJwt = async () => {
    if (!tokenResult || !firebaseUser) return;
    setRevokeMsg(null);
    setTokenError(null);
    try {
      await pgRevokeOAuthToken(firebaseUser, {
        targetType: 'jti',
        identifier: tokenResult.jti,
      });
      setRevokeMsg(`JWT jti=${tokenResult.jti} revoked in Redis.`);
    } catch (err) {
      setTokenError(err instanceof Error ? err.message : 'Failed to revoke JWT.');
    }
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
                  {activeMeshSvc.meshMtlsEnabled ? 'Client mTLS (Edge)' : 'One-Way TLS 1.3'}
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
              <div className="space-y-2.5 py-2 border-b border-slate-200 dark:border-slate-800">
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-slate-900 dark:text-slate-100">
                      Client &harr; Gateway mTLS (Edge)
                    </p>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Enforce client certificate verified by Nginx proxy for {activeMeshSvc.slug}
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
                    className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors shrink-0 disabled:opacity-60 disabled:cursor-not-allowed ${
                      activeMeshSvc.meshMtlsEnabled
                        ? 'border-emerald-300 dark:border-emerald-800 text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/30'
                        : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    {activeMeshSvc.meshMtlsEnabled ? 'Enabled' : 'Disabled'}
                  </button>
                </div>
                {activeMeshSvc.meshMtlsEnabled && (
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-3 space-y-1.5">
                    <p className="text-[11px] font-medium text-slate-700 dark:text-slate-300">
                      Aktifkan di <code className="font-mono">nginx-ui</code> + set{' '}
                      <code className="font-mono">AEGIS_MTLS_PROXY_SECRET</code> di <code className="font-mono">.env</code> BE:
                    </p>
                    <pre className="text-[10.5px] leading-relaxed font-mono text-slate-800 dark:text-slate-200 overflow-x-auto">{`ssl_client_certificate /etc/nginx/certs/client-ca.pem;
ssl_verify_client optional; # atau "on" untuk wajib semua client
proxy_set_header X-Aegis-Proxy-Secret "<SAME_SECRET>";
proxy_set_header X-Client-Cert-Verify $ssl_client_verify;
proxy_set_header X-Client-Cert-DN $ssl_client_s_dn;
proxy_set_header X-Client-Cert-Fingerprint $ssl_client_fingerprint;`}</pre>
                  </div>
                )}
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
                disabled={!activeTenant || issuing}
                className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 transition-colors whitespace-nowrap disabled:opacity-50"
              >
                <Plus className="w-3.5 h-3.5" />
                {issuing ? 'Issuing…' : 'Issue OAuth2 Client'}
              </button>
            </div>
            {clientError && <p className="md:col-span-12 text-xs text-red-600 dark:text-red-400">{clientError}</p>}
            {oneTimeCreds && (
              <div className="md:col-span-12 flex flex-wrap items-center justify-between gap-3 p-3 rounded-lg border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/30 text-xs">
                <div className="flex items-start gap-2 text-amber-900 dark:text-amber-200 min-w-0">
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                  <div className="space-y-0.5 min-w-0">
                    <div>
                      Client ID: <code className="font-mono font-semibold">{oneTimeCreds.clientId}</code>
                    </div>
                    <div className="break-all">
                      One-time Client Secret (stored hashed with salted SHA-256):{' '}
                      <code className="font-mono font-semibold">{oneTimeCreds.secret}</code>
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard?.writeText(oneTimeCreds.secret);
                    setCopiedSecret(true);
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-amber-400 dark:border-amber-700 text-amber-900 dark:text-amber-200 hover:bg-amber-100 dark:hover:bg-amber-900/40 shrink-0"
                >
                  <Copy className="w-3 h-3" />
                  {copiedSecret ? 'Copied' : 'Copy Secret'}
                </button>
              </div>
            )}
          </form>
        )}

        {/* Real OAuth2 Token Exchange Tester */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Built-in OAuth2 Token Server (client_credentials → HS256 JWT)
              </h4>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Public gateway endpoint:{' '}
                <code className="font-mono">{effectiveGatewayBase}/oauth/token</code>
                {storageMode !== 'postgres' && ' · Connect PostgreSQL to enable live token issuance.'}
              </p>
            </div>
          </div>

          <form onSubmit={handleTestTokenExchange} className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end">
            <div className="md:col-span-3">
              <label htmlFor="tok-client-id" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                client_id
              </label>
              <input
                id="tok-client-id"
                type="text"
                value={testClientId}
                onChange={(e) => setTestClientId(e.target.value)}
                placeholder="ag_cli_..."
                className="w-full px-2.5 py-1.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div className="md:col-span-4">
              <label htmlFor="tok-client-secret" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                client_secret
              </label>
              <input
                id="tok-client-secret"
                type="password"
                value={testClientSecret}
                onChange={(e) => setTestClientSecret(e.target.value)}
                placeholder="ag_sec_..."
                className="w-full px-2.5 py-1.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div className="md:col-span-2">
              <label htmlFor="tok-scope" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                scope (optional)
              </label>
              <input
                id="tok-scope"
                type="text"
                value={testScope}
                onChange={(e) => setTestScope(e.target.value)}
                placeholder="api:read"
                className="w-full px-2.5 py-1.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div className="md:col-span-3">
              <button
                type="submit"
                disabled={exchanging || storageMode !== 'postgres'}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-emerald-900/40 disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5" />
                {exchanging ? 'Exchanging…' : 'Test Token Exchange'}
              </button>
            </div>
          </form>

          {tokenError && (
            <p className="text-xs text-red-600 dark:text-red-400">{tokenError}</p>
          )}
          {revokeMsg && (
            <p className="text-xs text-emerald-700 dark:text-emerald-400">{revokeMsg}</p>
          )}

          {tokenResult && (
            <div className="rounded-lg border border-emerald-200 dark:border-emerald-900 bg-slate-950 p-3 space-y-2 text-xs font-mono text-slate-100">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-emerald-400">
                <span>
                  Bearer JWT issued · tenant={tokenResult.tenantId} · exp={tokenResult.expiresIn}s · scope={tokenResult.scope}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard?.writeText(tokenResult.accessToken);
                      setCopiedJwt(true);
                    }}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-emerald-700 text-emerald-300 hover:bg-emerald-950"
                  >
                    {copiedJwt ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    {copiedJwt ? 'Copied' : 'Copy JWT'}
                  </button>
                  {isAdmin && storageMode === 'postgres' && (
                    <button
                      type="button"
                      onClick={() => void handleRevokeIssuedJwt()}
                      className="px-2 py-0.5 rounded border border-red-700 text-red-300 hover:bg-red-950"
                    >
                      Revoke jti
                    </button>
                  )}
                </div>
              </div>
              {!tokenResult.synced && (
                <p className="text-[11px] text-amber-300">
                  Note: AEGIS_JWT_HS256_SECRET is not set on this Control Plane yet — set the same secret on FE and Rust BE so this JWT validates across both.
                </p>
              )}
              <div className="break-all text-slate-300 text-[11px] leading-relaxed">
                {tokenResult.accessToken}
              </div>
            </div>
          )}

          <pre className="p-3 rounded-lg bg-slate-950 text-slate-200 text-[11px] font-mono overflow-x-auto leading-relaxed">
{`curl -X POST "${effectiveGatewayBase}/oauth/token" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  -d "grant_type=client_credentials&client_id=${testClientId || '<CLIENT_ID>'}&client_secret=<CLIENT_SECRET>"`}
          </pre>
        </div>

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
