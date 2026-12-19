import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  GitCompare,
  History,
  KeyRound,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Smartphone,
  Trash2,
} from 'lucide-react';
import {
  GatewayService,
  MakerCheckerRevision,
  MobileAttestationMode,
  OasValidationMode,
  ProductionBaselinePolicy,
  RateLimitKeyStrategy,
  RedisFailMode,
  RevokedTokenEntry,
} from '../types/gateway';
import {
  canApproveRevision,
  computePolicyDryRunDiff,
  computeSimpleChecksum,
  evaluateMobileAttestation,
  MobileAttestationInput,
  resolveProductionPolicy,
  scrubPiiText,
} from '../utils/productionBaseline';

interface ProductionBaselineSectionProps {
  api: GatewayService;
  actorEmail?: string;
  readOnly?: boolean;
  onUpdateApi: (
    apiId: string,
    updater: (curr: GatewayService) => GatewayService,
    auditSummary?: string
  ) => void;
}

export const ProductionBaselineSection: React.FC<ProductionBaselineSectionProps> = ({
  api,
  actorEmail = '',
  readOnly = false,
  onUpdateApi,
}) => {
  const activePolicy = useMemo(() => resolveProductionPolicy(api), [api]);
  const [draft, setDraft] = useState<ProductionBaselinePolicy>(activePolicy);
  const [allowCidrsInput, setAllowCidrsInput] = useState(activePolicy.ipAllowlistCidrs.join(', '));
  const [denyCidrsInput, setDenyCidrsInput] = useState(activePolicy.ipDenylistCidrs.join(', '));
  const [androidPkgsInput, setAndroidPkgsInput] = useState(activePolicy.androidPackageNames.join(', '));
  const [androidCertsInput, setAndroidCertsInput] = useState(
    activePolicy.androidCertSha256Digests.join(', ')
  );
  const [iosBundlesInput, setIosBundlesInput] = useState(activePolicy.iosBundleIds.join(', '));

  // Interactive Mobile App Attestation Tester preset
  const [attestPreset, setAttestPreset] = useState<
    'android_ok' | 'android_tampered' | 'android_rooted' | 'ios_ok' | 'ios_replay'
  >('android_ok');

  // Instant Token Revocation form
  const [revokeType, setRevokeType] = useState<'jti' | 'sub'>('jti');
  const [revokeIdentifier, setRevokeIdentifier] = useState('');
  const [revokeReason, setRevokeReason] = useState('User logout / offboarding');

  // Maker-Checker Reviewer email
  const [checkerEmail, setCheckerEmail] = useState('');
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; msg: string } | null>(null);

  // UU PDP PII Scrubbing live tester
  const [piiSample, setPiiSample] = useState(
    'Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.secret | NIK=3174051208910004 | NPWP=01.234.567.8-012.000'
  );

  useEffect(() => {
    const resolved = resolveProductionPolicy(api);
    setDraft(resolved);
    setAllowCidrsInput(resolved.ipAllowlistCidrs.join(', '));
    setDenyCidrsInput(resolved.ipDenylistCidrs.join(', '));
    setAndroidPkgsInput(resolved.androidPackageNames.join(', '));
    setAndroidCertsInput(resolved.androidCertSha256Digests.join(', '));
    setIosBundlesInput(resolved.iosBundleIds.join(', '));
    setFeedback(null);
  }, [api.id, api.productionPolicy]);

  const attestationTestResult = useMemo(() => {
    const pkg = draft.androidPackageNames[0] || 'com.example.mobile';
    const cert =
      draft.androidCertSha256Digests[0] || 'A1:B2:C3:D4:E5:F6:77:88:99:00:AA:BB:CC:DD:EE:FF';
    const bundle = draft.iosBundleIds[0] || 'com.example.mobile.ios';
    const team = draft.iosTeamId || '9A8B7C6D5E';

    const sampleMap: Record<typeof attestPreset, MobileAttestationInput> = {
      android_ok: {
        platform: 'android',
        packageName: pkg,
        appRecognitionVerdict: 'PLAY_RECOGNIZED',
        certSha256Digest: cert,
        deviceVerdicts: ['MEETS_BASIC_INTEGRITY', 'MEETS_DEVICE_INTEGRITY', 'MEETS_STRONG_INTEGRITY'],
        nonceValid: true,
      },
      android_tampered: {
        platform: 'android',
        packageName: pkg,
        appRecognitionVerdict: 'UNRECOGNIZED_VERSION',
        certSha256Digest: 'FF:EE:DD:CC:BB:AA',
        deviceVerdicts: ['MEETS_DEVICE_INTEGRITY'],
        nonceValid: true,
      },
      android_rooted: {
        platform: 'android',
        packageName: pkg,
        appRecognitionVerdict: 'PLAY_RECOGNIZED',
        certSha256Digest: cert,
        deviceVerdicts: ['MEETS_BASIC_INTEGRITY'],
        nonceValid: true,
      },
      ios_ok: {
        platform: 'ios',
        teamId: team,
        bundleId: bundle,
        keyId: 'k_ios_9f82a4c71d2e',
        assertionValid: true,
        nonceValid: true,
        previousCounter: 14,
        currentCounter: 15,
      },
      ios_replay: {
        platform: 'ios',
        teamId: team,
        bundleId: bundle,
        keyId: 'k_ios_9f82a4c71d2e',
        assertionValid: true,
        nonceValid: true,
        previousCounter: 15,
        currentCounter: 15,
      },
    };

    return evaluateMobileAttestation(
      draft,
      sampleMap[attestPreset],
      `${api.contextPath}/v2/mobile`,
      'tr_attest_sim_01'
    );
  }, [draft, attestPreset, api.contextPath]);

  const dryRunDiffs = useMemo(
    () => computePolicyDryRunDiff(activePolicy, draft),
    [activePolicy, draft]
  );

  const revisions = api.revisions || [];
  const revokedTokens = api.revokedTokens || [];

  const handleStageMakerChecker = () => {
    if (readOnly) return;
    if (dryRunDiffs.length === 0) {
      setFeedback({ kind: 'err', msg: 'No policy changes detected to stage.' });
      return;
    }
    const nextRevNum =
      revisions.reduce((max, r) => Math.max(max, r.revisionNumber), 0) + 1;
    const rev: MakerCheckerRevision = {
      id: `rev_${Date.now().toString(36)}`,
      revisionNumber: nextRevNum,
      checksum: computeSimpleChecksum(JSON.stringify(draft)),
      diffSummary: dryRunDiffs.join('; '),
      createdBy: actorEmail,
      status: 'PENDING_APPROVAL',
      createdAt: new Date().toISOString().replace('T', ' ').slice(0, 19),
      snapshotPolicy: { ...draft },
    };
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        revisions: [rev, ...(curr.revisions || [])],
      }),
      `Staged P0/P1 revision #${nextRevNum} for Maker-Checker approval`
    );
    setFeedback({
      kind: 'ok',
      msg: `Revision #${nextRevNum} staged (${rev.checksum}). A different operator must approve before live activation.`,
    });
  };

  const handleApproveRevision = (rev: MakerCheckerRevision) => {
    if (readOnly) return;
    const check = canApproveRevision(rev, checkerEmail);
    if (!check.allowed) {
      setFeedback({ kind: 'err', msg: check.reason || 'Approval denied.' });
      return;
    }
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        productionPolicy: { ...rev.snapshotPolicy },
        revisions: (curr.revisions || []).map((r) =>
          r.id === rev.id
            ? { ...r, status: 'APPROVED', approvedBy: checkerEmail.trim() }
            : r
        ),
      }),
      `Approved & activated P0/P1 revision #${rev.revisionNumber} by ${checkerEmail}`
    );
    setFeedback({
      kind: 'ok',
      msg: `Revision #${rev.revisionNumber} approved by ${checkerEmail} and synced to gateway config.`,
    });
  };

  const handleRollbackRevision = (rev: MakerCheckerRevision) => {
    if (readOnly) return;
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        productionPolicy: { ...rev.snapshotPolicy },
        revisions: (curr.revisions || []).map((r) =>
          r.id === rev.id ? { ...r, status: 'ROLLED_BACK' } : r
        ),
      }),
      `Rolled back ${api.name} production policy to revision #${rev.revisionNumber}`
    );
    setFeedback({
      kind: 'ok',
      msg: `Rolled back live policy to revision #${rev.revisionNumber} (${rev.checksum}).`,
    });
  };

  const handleQuickToggleKillSwitch = () => {
    if (readOnly) return;
    const nextVal = !activePolicy.killSwitchEnabled;
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        productionPolicy: {
          ...resolveProductionPolicy(curr),
          killSwitchEnabled: nextVal,
        },
      }),
      `${nextVal ? 'Activated' : 'Cleared'} emergency kill-switch on ${api.name}`
    );
  };

  const handleAddRevocation = (e: React.FormEvent) => {
    e.preventDefault();
    if (readOnly) return;
    const cleaned = revokeIdentifier.trim();
    if (!cleaned) return;
    const entry: RevokedTokenEntry = {
      id: `rvk_${Date.now().toString(36)}`,
      targetType: revokeType,
      identifier: cleaned,
      reason: revokeReason.trim() || 'Manual revocation',
      revokedBy: actorEmail,
      revokedAt: new Date().toISOString().replace('T', ' ').slice(0, 19),
    };
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        revokedTokens: [entry, ...(curr.revokedTokens || [])],
      }),
      `Revoked ${revokeType.toUpperCase()} "${cleaned}" in Host Redis`
    );
    setRevokeIdentifier('');
  };

  const handleRemoveRevocation = (id: string) => {
    onUpdateApi(
      api.id,
      (curr) => ({
        ...curr,
        revokedTokens: (curr.revokedTokens || []).filter((r) => r.id !== id),
      }),
      `Cleared token revocation entry ${id}`
    );
  };

  return (
    <div className="space-y-6">
      {/* 1. Emergency Kill-Switch Banner */}
      <section
        className={`rounded-xl border p-5 flex flex-wrap items-center justify-between gap-4 ${
          activePolicy.killSwitchEnabled
            ? 'bg-red-50 dark:bg-red-950/30 border-red-300 dark:border-red-800'
            : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800'
        }`}
      >
        <div className="flex items-start gap-3">
          <AlertTriangle
            className={`w-5 h-5 mt-0.5 shrink-0 ${
              activePolicy.killSwitchEnabled
                ? 'text-red-600 dark:text-red-400'
                : 'text-amber-500'
            }`}
          />
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Emergency Kill-Switch &amp; Maintenance Mode
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
              Immediately halts traffic on <code className="font-mono">{api.contextPath}</code> with RFC 9457 <code className="font-mono">HTTP 503</code> and <code className="font-mono">Retry-After: {activePolicy.killSwitchRetryAfterSec}s</code> without touching external load balancers.
            </p>
          </div>
        </div>
        {!readOnly && (
          <button
            type="button"
            data-testid="kill-switch-toggle-btn"
            onClick={handleQuickToggleKillSwitch}
            className={`px-4 py-2 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap ${
              activePolicy.killSwitchEnabled
                ? 'bg-emerald-600 text-white hover:bg-emerald-700'
                : 'bg-red-600 text-white hover:bg-red-700'
            }`}
          >
            {activePolicy.killSwitchEnabled ? 'Restore Normal Traffic' : 'Activate Kill-Switch (503)'}
          </button>
        )}
      </section>

      {/* 2. P0 + P1 Runtime Hardening, NAT-Safe Rate Limit, Resilience & Compliance Controls */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-center gap-2">
            <Sliders className="w-4 h-4 text-indigo-600 dark:text-indigo-400 shrink-0" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Production Hardening, Resilience &amp; Compliance (P0 + P1)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Changes below preview in Dry-Run Diff and sync to Host PostgreSQL &amp; Rust Data Plane upon Maker-Checker approval.
              </p>
            </div>
          </div>
          <span className="text-[11px] font-mono text-indigo-700 dark:text-indigo-300 bg-indigo-50 dark:bg-indigo-950/50 border border-indigo-200 dark:border-indigo-800 px-2.5 py-1 rounded-md">
            RFC 9457 · Autonomous LKG Snapshot ON
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {/* Card A: NAT-Safe Rate Limit & Redis Outage Mode */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-300">
              NAT-Safe Rate Limiting &amp; Redis Outage Behavior
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="p0-rl-key" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Rate-Limit Identity Key
                </label>
                <select
                  id="p0-rl-key"
                  value={draft.rateLimitKeyStrategy}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      rateLimitKeyStrategy: e.target.value as RateLimitKeyStrategy,
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                >
                  <option value="jwt_sub_tenant">JWT sub + Tenant (NAT-Safe)</option>
                  <option value="api_key">Subscribed API Key</option>
                  <option value="tenant_service">Tenant + Service Quota</option>
                  <option value="client_ip">Client IP (Legacy)</option>
                </select>
              </div>
              <div>
                <label htmlFor="p0-redis-fail" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  When Host Redis Is Down
                </label>
                <select
                  id="p0-redis-fail"
                  value={draft.redisFailMode}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      redisFailMode: e.target.value as RedisFailMode,
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                >
                  <option value="fail_open">Fail-Open (Local Node Fallback)</option>
                  <option value="fail_closed">Fail-Closed (Reject HTTP 503)</option>
                </select>
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="p0-oas-mode" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  OpenAPI / JSON Threat Validation
                </label>
                <select
                  id="p0-oas-mode"
                  value={draft.oasValidationMode}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      oasValidationMode: e.target.value as OasValidationMode,
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                >
                  <option value="shadow">Shadow (Log Violations Only)</option>
                  <option value="enforce">Enforce (Reject 400/413)</option>
                  <option value="off">Disabled</option>
                </select>
              </div>
              <div>
                <label htmlFor="p0-cache-ttl" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  GET Response Cache TTL (sec)
                </label>
                <input
                  id="p0-cache-ttl"
                  type="number"
                  min={0}
                  max={3600}
                  value={draft.responseCacheTtlSec}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      responseCacheTtlSec: Math.max(0, Number(e.target.value) || 0),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>
          </div>

          {/* Card B: Payload & Network Hardening */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-300">
              Payload Limits &amp; IP CIDR Filtering
            </h3>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="p0-max-body" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Max Body Size (KB)
                </label>
                <input
                  id="p0-max-body"
                  type="number"
                  min={64}
                  max={51200}
                  value={Math.round(draft.maxBodyBytes / 1024)}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      maxBodyBytes: Math.max(64, Number(e.target.value) || 2048) * 1024,
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="p0-json-depth" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Max JSON Nesting Depth
                </label>
                <input
                  id="p0-json-depth"
                  type="number"
                  min={4}
                  max={64}
                  value={draft.maxJsonDepth}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      maxJsonDepth: Math.max(4, Number(e.target.value) || 16),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="p0-ip-allow" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  IP Allowlist CIDRs (optional)
                </label>
                <input
                  id="p0-ip-allow"
                  type="text"
                  placeholder="10.0.0.0/8, 203.0.113.10/32"
                  value={allowCidrsInput}
                  onChange={(e) => {
                    setAllowCidrsInput(e.target.value);
                    setDraft((prev) => ({
                      ...prev,
                      ipAllowlistCidrs: e.target.value
                        .split(',')
                        .map((s) => s.trim())
                        .filter(Boolean),
                    }));
                  }}
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="p0-ip-deny" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  IP Denylist CIDRs
                </label>
                <input
                  id="p0-ip-deny"
                  type="text"
                  placeholder="198.51.100.0/24"
                  value={denyCidrsInput}
                  onChange={(e) => {
                    setDenyCidrsInput(e.target.value);
                    setDraft((prev) => ({
                      ...prev,
                      ipDenylistCidrs: e.target.value
                        .split(',')
                        .map((s) => s.trim())
                        .filter(Boolean),
                    }));
                  }}
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>
          </div>

          {/* Card C: Circuit Breaker, Multi-Stage Timeouts & Safe Retries */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-300">
              Circuit Breaker, Multi-Stage Timeouts &amp; Safe Retries
            </h3>
            <div className="grid grid-cols-3 gap-2.5">
              <div>
                <label htmlFor="p0-cb-fail" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  CB Fail Threshold
                </label>
                <input
                  id="p0-cb-fail"
                  type="number"
                  min={1}
                  max={50}
                  value={draft.cbFailureThreshold}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      cbFailureThreshold: Math.max(1, Number(e.target.value) || 5),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="p0-cb-open" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  CB Open (sec)
                </label>
                <input
                  id="p0-cb-open"
                  type="number"
                  min={5}
                  max={300}
                  value={draft.cbOpenSeconds}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      cbOpenSeconds: Math.max(5, Number(e.target.value) || 30),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="p0-retries" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Safe Retries
                </label>
                <input
                  id="p0-retries"
                  type="number"
                  min={0}
                  max={5}
                  value={draft.safeRetryMaxAttempts}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      safeRetryMaxAttempts: Math.max(0, Math.min(5, Number(e.target.value) || 0)),
                    }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>
            <div className="grid grid-cols-3 gap-2.5">
              <div>
                <label htmlFor="p0-t-conn" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Connect (ms)
                </label>
                <input
                  id="p0-t-conn"
                  type="number"
                  value={draft.connectTimeoutMs}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, connectTimeoutMs: Math.max(100, Number(e.target.value) || 1500) }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="p0-t-read" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Read (ms)
                </label>
                <input
                  id="p0-t-read"
                  type="number"
                  value={draft.readTimeoutMs}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, readTimeoutMs: Math.max(500, Number(e.target.value) || 8000) }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="p0-t-write" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Write (ms)
                </label>
                <input
                  id="p0-t-write"
                  type="number"
                  value={draft.writeTimeoutMs}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, writeTimeoutMs: Math.max(500, Number(e.target.value) || 5000) }))
                  }
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>
          </div>

          {/* Card D: Compliance Indonesia (UU PDP PII Scrubbing & BI SNAP HMAC + Idempotency) */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-300">
              Compliance Controls (UU PDP &amp; BI SNAP / Webhook Guard)
            </h3>
            <div className="space-y-2.5">
              <label className="flex items-center justify-between gap-3 cursor-pointer text-xs text-slate-800 dark:text-slate-200">
                <span>UU PDP Automatic PII Log Scrubbing (NIK, NPWP, Bearer)</span>
                <input
                  type="checkbox"
                  checked={draft.piiScrubbingEnabled}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, piiScrubbingEnabled: e.target.checked }))
                  }
                  className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-600"
                />
              </label>
              <label className="flex items-center justify-between gap-3 cursor-pointer text-xs text-slate-800 dark:text-slate-200">
                <span>BI SNAP / B2B HMAC-SHA512 Signature &amp; Timestamp Check</span>
                <input
                  type="checkbox"
                  data-testid="p0-hmac-toggle"
                  checked={draft.hmacSnapEnabled}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, hmacSnapEnabled: e.target.checked }))
                  }
                  className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-600"
                />
              </label>
              <label className="flex items-center justify-between gap-3 cursor-pointer text-xs text-slate-800 dark:text-slate-200">
                <span>Require Idempotency-Key on POST (Anti-Replay via Redis)</span>
                <input
                  type="checkbox"
                  checked={draft.idempotencyRequired}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, idempotencyRequired: e.target.checked }))
                  }
                  className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-600"
                />
              </label>
            </div>

            <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-1.5">
              <label htmlFor="pii-scrub-input" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                UU PDP Log Scrubbing Live Preview
              </label>
              <input
                id="pii-scrub-input"
                type="text"
                value={piiSample}
                onChange={(e) => setPiiSample(e.target.value)}
                className="w-full px-2.5 py-1.5 text-[11px] font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
              />
              <p
                data-testid="pii-scrub-output"
                className="px-2.5 py-1.5 rounded-md bg-slate-950 text-emerald-300 text-[11px] font-mono break-all"
              >
                {draft.piiScrubbingEnabled ? scrubPiiText(piiSample) : piiSample}
              </p>
            </div>
          </div>
        </div>

        {/* Card E: Mobile App Attestation (Google Play Integrity API & Apple App Attest) */}
        <div
          data-testid="mobile-attestation-card"
          className="rounded-xl border border-indigo-200/80 dark:border-indigo-900/60 bg-slate-50/70 dark:bg-slate-950/40 p-5 space-y-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <span className="inline-flex items-center justify-center w-7 h-7 rounded-lg bg-indigo-600 text-white shrink-0 mt-0.5">
                <Smartphone className="w-4 h-4" />
              </span>
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Mobile App Attestation (Google Play Integrity &amp; Apple App Attest)
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                  Verifies that mobile requests come strictly from genuine Play Store / App Store binaries on untampered devices using single-use Host Redis nonces (<code className="font-mono">GET /_aegis/attestation/challenge</code>).
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="p1-attest-mode" className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
                Enforcement:
              </label>
              <select
                id="p1-attest-mode"
                data-testid="mobile-attestation-mode-select"
                value={draft.mobileAttestationMode}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    mobileAttestationMode: e.target.value as MobileAttestationMode,
                  }))
                }
                className="px-2.5 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
              >
                <option value="off">Off (Disabled)</option>
                <option value="shadow">Shadow (Log Violations Only)</option>
                <option value="enforce">Enforce (Reject HTTP 403)</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Android Play Integrity Settings */}
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                  Android — Google Play Integrity API
                </span>
                <span className="text-[10px] font-mono text-slate-500">
                  X-Play-Integrity-Token
                </span>
              </div>
              <div>
                <label htmlFor="p1-android-pkgs" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Allowed Package Names (comma-separated)
                </label>
                <input
                  id="p1-android-pkgs"
                  type="text"
                  value={androidPkgsInput}
                  onChange={(e) => {
                    setAndroidPkgsInput(e.target.value);
                    setDraft((prev) => ({
                      ...prev,
                      androidPackageNames: e.target.value
                        .split(',')
                        .map((s) => s.trim())
                        .filter(Boolean),
                    }));
                  }}
                  placeholder="id.finpay.mobile, id.finpay.merchant"
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="p1-android-certs" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  APK Signing Certificate SHA-256 Digest(s)
                </label>
                <input
                  id="p1-android-certs"
                  type="text"
                  value={androidCertsInput}
                  onChange={(e) => {
                    setAndroidCertsInput(e.target.value);
                    setDraft((prev) => ({
                      ...prev,
                      androidCertSha256Digests: e.target.value
                        .split(',')
                        .map((s) => s.trim())
                        .filter(Boolean),
                    }));
                  }}
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>
              <label className="flex items-center justify-between gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer pt-1">
                <span>Require MEETS_STRONG_INTEGRITY (Block Rooted / Emulators)</span>
                <input
                  type="checkbox"
                  checked={draft.androidRequireStrongIntegrity}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      androidRequireStrongIntegrity: e.target.checked,
                    }))
                  }
                  className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-600"
                />
              </label>
            </div>

            {/* iOS Apple App Attest Settings */}
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-indigo-700 dark:text-indigo-400">
                  iOS — Apple App Attest (DCAppAttestService)
                </span>
                <span className="text-[10px] font-mono text-slate-500">
                  X-Apple-App-Attest-Assertion
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label htmlFor="p1-ios-team" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Apple Team ID (10-char)
                  </label>
                  <input
                    id="p1-ios-team"
                    type="text"
                    value={draft.iosTeamId}
                    onChange={(e) =>
                      setDraft((prev) => ({ ...prev, iosTeamId: e.target.value.trim() }))
                    }
                    placeholder="9A8B7C6D5E"
                    className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label htmlFor="p1-nonce-ttl" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Redis Nonce TTL (sec)
                  </label>
                  <input
                    id="p1-nonce-ttl"
                    type="number"
                    min={30}
                    max={600}
                    value={draft.attestationNonceTtlSec}
                    onChange={(e) =>
                      setDraft((prev) => ({
                        ...prev,
                        attestationNonceTtlSec: Math.max(30, Math.min(600, Number(e.target.value) || 180)),
                      }))
                    }
                    className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                </div>
              </div>
              <div>
                <label htmlFor="p1-ios-bundles" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Allowed iOS Bundle IDs (comma-separated)
                </label>
                <input
                  id="p1-ios-bundles"
                  type="text"
                  value={iosBundlesInput}
                  onChange={(e) => {
                    setIosBundlesInput(e.target.value);
                    setDraft((prev) => ({
                      ...prev,
                      iosBundleIds: e.target.value
                        .split(',')
                        .map((s) => s.trim())
                        .filter(Boolean),
                    }));
                  }}
                  placeholder="id.finpay.mobile.ios"
                  className="w-full px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Verifies <code className="font-mono">SHA256(&lt;TeamID&gt;.&lt;BundleID&gt;)</code> RP ID hash and strictly increasing sign counter in Host Redis.
              </p>
            </div>
          </div>

          {/* Interactive Mobile Attestation Live Tester */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Live Attestation Verifier Simulator
              </span>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    { id: 'android_ok', label: 'Android Play Store OK' },
                    { id: 'android_tampered', label: 'Tampered APK' },
                    { id: 'android_rooted', label: 'Rooted Android' },
                    { id: 'ios_ok', label: 'iOS App Attest OK' },
                    { id: 'ios_replay', label: 'iOS Counter Replay' },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    data-testid={`attest-sim-${item.id}`}
                    onClick={() => setAttestPreset(item.id)}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded-md border transition-colors ${
                      attestPreset === item.id
                        ? 'bg-indigo-600 border-indigo-600 text-white'
                        : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
            </div>

            <div
              data-testid="attest-sim-output"
              className={`rounded-lg px-3.5 py-2.5 text-xs font-mono border ${
                attestationTestResult.action === 'ALLOWED'
                  ? 'bg-emerald-50 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-800 text-emerald-800 dark:text-emerald-300'
                  : attestationTestResult.action === 'REJECT_403'
                    ? 'bg-red-50 dark:bg-red-950/30 border-red-200 dark:border-red-800 text-red-800 dark:text-red-300'
                    : 'bg-amber-50 dark:bg-amber-950/30 border-amber-200 dark:border-amber-800 text-amber-800 dark:text-amber-300'
              }`}
            >
              {attestationTestResult.action === 'ALLOWED' && (
                <span>[200 PASS] {attestationTestResult.summary}</span>
              )}
              {attestationTestResult.action === 'BYPASSED' && (
                <span>[BYPASSED] {attestationTestResult.reason} Switch Enforcement to &quot;Enforce&quot; or &quot;Shadow&quot; above to test blocking.</span>
              )}
              {attestationTestResult.action === 'SHADOW_LOGGED' && (
                <span>[SHADOW AUDIT] {attestationTestResult.reason}</span>
              )}
              {attestationTestResult.action === 'REJECT_403' && (
                <div className="space-y-1">
                  <div className="font-semibold">[403 BLOCKED] {attestationTestResult.reason}</div>
                  <pre className="text-[10px] opacity-90 whitespace-pre-wrap break-all">
                    {JSON.stringify(attestationTestResult.problem, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Dry-Run Diff & Maker-Checker Stage Bar */}
        <div className="rounded-xl border border-indigo-200 dark:border-indigo-900/60 bg-indigo-50/50 dark:bg-indigo-950/20 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <GitCompare className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Dry-Run Diff Preview ({dryRunDiffs.length} pending change{dryRunDiffs.length === 1 ? '' : 's'})
              </span>
            </div>
            {!readOnly && (
              <button
                type="button"
                data-testid="stage-maker-checker-btn"
                onClick={handleStageMakerChecker}
                disabled={dryRunDiffs.length === 0}
                className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 disabled:opacity-45 transition-colors"
              >
                Stage for Maker-Checker Approval
              </button>
            )}
          </div>

          {dryRunDiffs.length > 0 ? (
            <ul
              data-testid="dry-run-diff-list"
              className="space-y-1 text-xs font-mono text-indigo-900 dark:text-indigo-200"
            >
              {dryRunDiffs.map((line) => (
                <li key={line}>• {line}</li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Modify any setting above to inspect the exact Dry-Run Diff before staging an immutable revision.
            </p>
          )}

          {feedback && (
            <div
              className={`flex items-center gap-2 text-xs px-3 py-2 rounded-lg ${
                feedback.kind === 'ok'
                  ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800'
                  : 'bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300 border border-red-200 dark:border-red-800'
              }`}
            >
              {feedback.kind === 'ok' ? (
                <CheckCircle2 className="w-4 h-4 shrink-0" />
              ) : (
                <ShieldAlert className="w-4 h-4 shrink-0" />
              )}
              <span>{feedback.msg}</span>
            </div>
          )}
        </div>
      </section>

      {/* 3. Maker-Checker Approval Queue & 1-Click Rollback (N-1) */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <History className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Maker-Checker Revisions &amp; 1-Click Rollback (N-1)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Four-Eyes governance enforces that the approving reviewer differs from the maker who staged the revision.
              </p>
            </div>
          </div>

          {!readOnly && (
            <div className="flex items-center gap-2">
              <label htmlFor="checker-email" className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                Reviewer Identity:
              </label>
              <input
                id="checker-email"
                type="email"
                placeholder="reviewer@company.id"
                value={checkerEmail}
                onChange={(e) => setCheckerEmail(e.target.value)}
                className="px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
          )}
        </div>

        {revisions.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400 py-3">
            No revisions staged yet.
          </p>
        ) : (
          <div className="space-y-2.5">
            {revisions.map((rev) => (
              <div
                key={rev.id}
                data-testid={`revision-row-${rev.revisionNumber}`}
                className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 flex flex-wrap items-center justify-between gap-3"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      Rev #{rev.revisionNumber}
                    </span>
                    <span className="text-[11px] font-mono text-slate-500">{rev.checksum}</span>
                    <span
                      className={`text-[10px] font-semibold uppercase px-2 py-0.5 rounded ${
                        rev.status === 'APPROVED'
                          ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300'
                          : rev.status === 'PENDING_APPROVAL'
                            ? 'bg-amber-100 dark:bg-amber-950 text-amber-800 dark:text-amber-300'
                            : 'bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-300'
                      }`}
                    >
                      {rev.status}
                    </span>
                  </div>
                  <p className="text-xs font-mono text-slate-600 dark:text-slate-400 break-all">
                    {rev.diffSummary}
                  </p>
                  <p className="text-[11px] text-slate-500">
                    Maker: {rev.createdBy} · {rev.createdAt}
                    {rev.approvedBy ? ` · Checker: ${rev.approvedBy}` : ''}
                  </p>
                </div>

                {!readOnly && (
                  <div className="flex items-center gap-2 shrink-0">
                    {rev.status === 'PENDING_APPROVAL' && (
                      <button
                        type="button"
                        data-testid={`approve-rev-${rev.revisionNumber}`}
                        onClick={() => handleApproveRevision(rev)}
                        className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold rounded-lg bg-emerald-600 text-white hover:bg-emerald-700 transition-colors"
                      >
                        <ShieldCheck className="w-3.5 h-3.5" />
                        Approve &amp; Apply
                      </button>
                    )}
                    {rev.status === 'APPROVED' && (
                      <button
                        type="button"
                        onClick={() => handleRollbackRevision(rev)}
                        className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        Rollback Here
                      </button>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* 4. Instant Token Revocation (Host Redis Hot-Path Deny) */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Instant Token Revocation (Host Redis)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Immediately rejects active JWT tokens by <code className="font-mono">jti</code> or user <code className="font-mono">sub</code> on logout or employee offboarding before token expiry.
            </p>
          </div>
        </div>

        {!readOnly && (
          <form onSubmit={handleAddRevocation} className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
            <select
              aria-label="Revocation target type"
              value={revokeType}
              onChange={(e) => setRevokeType(e.target.value as 'jti' | 'sub')}
              className="md:col-span-2 px-2.5 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            >
              <option value="jti">JWT jti</option>
              <option value="sub">User sub</option>
            </select>
            <input
              type="text"
              placeholder="e.g. jti_992104ab or usr_offboarded_42"
              value={revokeIdentifier}
              onChange={(e) => setRevokeIdentifier(e.target.value)}
              className="md:col-span-4 px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              placeholder="Reason (logout / offboarding / compromised)"
              value={revokeReason}
              onChange={(e) => setRevokeReason(e.target.value)}
              className="md:col-span-4 px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              className="md:col-span-2 px-3 py-2 text-xs font-semibold rounded-lg bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900 hover:opacity-90 transition-opacity"
            >
              Revoke Now
            </button>
          </form>
        )}

        {revokedTokens.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            No revoked tokens recorded.
          </p>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
            {revokedTokens.map((item) => (
              <div
                key={item.id}
                className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span className="font-mono font-semibold uppercase text-red-700 dark:text-red-400">
                    {item.targetType}
                  </span>
                  <code className="font-mono text-slate-900 dark:text-slate-100">
                    {item.identifier}
                  </code>
                  <span className="text-slate-500">· {item.reason}</span>
                </div>
                {!readOnly && (
                  <button
                    type="button"
                    onClick={() => handleRemoveRevocation(item.id)}
                    aria-label={`Clear revocation ${item.identifier}`}
                    className="p-1 text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};
