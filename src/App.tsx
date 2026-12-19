import React, { useEffect, useMemo, useState } from 'react';
import { onAuthStateChanged, User } from 'firebase/auth';
import { AnimatePresence, motion } from 'motion/react';
import {
  AppWindow,
  Bell,
  Building2,
  ChevronsLeft,
  ChevronsRight,
  Cloud,
  ExternalLink,
  Eye,
  FileJson,
  HelpCircle,
  Home,
  LogOut,
  Menu,
  MessageSquare,
  Moon,
  Network,
  RefreshCw,
  Rocket,
  Settings,
  Shield,
  ShieldCheck,
  Sun,
  X,
} from 'lucide-react';
import { ApiAnalyticsAuditSection } from './components/ApiAnalyticsAuditSection';
import { ApiDesignPlansSection } from './components/ApiDesignPlansSection';
import { ApiProxyGeneralSection } from './components/ApiProxyGeneralSection';
import { AuthGatePage } from './components/AuthGatePage';
import { ErrorBoundary } from './components/ErrorBoundary';
import { GlobalConsoleViews } from './components/GlobalConsoleViews';
import { InteractiveDocsPortal } from './components/InteractiveDocsPortal';
import { MeshSecuritySection } from './components/MeshSecuritySection';
import { OverviewSection } from './components/OverviewSection';
import { PolicyStudioSection } from './components/PolicyStudioSection';
import { RustBlueprintSection } from './components/RustBlueprintSection';
import { ServicesOpenApiSection } from './components/ServicesOpenApiSection';
import { TrafficControlSection } from './components/TrafficControlSection';
import {
  auth,
  AuthenticatedSession,
  deleteServiceInFirestore,
  fetchFirestoreWorkspace,
  logoutUser,
  resolveAuthenticatedSession,
  revokeOAuthClientInFirestore,
  saveAuditEventToFirestore,
  saveBroadcastMessageToFirestore,
  saveOAuthClientToFirestore,
  saveServiceToFirestore,
  saveTenantToFirestore,
  updateServicePolicyInFirestore,
  updateTenantPqcInFirestore,
} from './lib/firebase';
import {
  ApiSubSection,
  AuditEventRecord,
  BroadcastMessage,
  EnvironmentId,
  GatewayLogEntry,
  GatewayService,
  OAuthClientRecord,
  PqcProfile,
  PrimarySection,
  Tenant,
  UserRole,
} from './types/gateway';

interface PrimaryNavItem {
  id: Exclude<PrimarySection, 'developer_portal'>;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const PRIMARY_NAV_ITEMS: PrimaryNavItem[] = [
  { id: 'dashboard', label: 'Dashboard', icon: Home },
  { id: 'apis', label: 'APIs', icon: Cloud },
  { id: 'applications', label: 'Applications', icon: AppWindow },
  { id: 'gateways', label: 'Gateways', icon: Network },
  { id: 'audit', label: 'Audit', icon: ShieldCheck },
  { id: 'messages', label: 'Messages', icon: MessageSquare },
  { id: 'settings', label: 'Settings', icon: Settings },
];

interface ApiNavGroup {
  heading: string;
  items: { id: ApiSubSection; label: string }[];
}

const API_NAV_GROUPS: ApiNavGroup[] = [
  {
    heading: 'Portal',
    items: [
      { id: 'portal_general', label: 'General' },
      { id: 'portal_plans', label: 'Plans' },
      { id: 'portal_docs', label: 'Documentation' },
      { id: 'portal_access', label: 'User & Group Access' },
    ],
  },
  {
    heading: 'Proxy',
    items: [
      { id: 'proxy_general', label: 'General' },
      { id: 'proxy_backend', label: 'Backend Services' },
    ],
  },
  {
    heading: 'Analytics',
    items: [
      { id: 'analytics_overview', label: 'Overview' },
      { id: 'analytics_logs', label: 'Logs' },
      { id: 'analytics_paths', label: 'Path mappings' },
      { id: 'analytics_alerts', label: 'Alerts' },
    ],
  },
  {
    heading: 'Audit',
    items: [
      { id: 'audit_log', label: 'Audit' },
      { id: 'audit_history', label: 'History' },
      { id: 'audit_events', label: 'Events' },
    ],
  },
  {
    heading: 'Notifications',
    items: [
      { id: 'notifications', label: 'Notifications' },
      { id: 'analytics_alerts', label: 'Alerts' },
    ],
  },
];

function GatewayWorkspace() {
  const [primarySection, setPrimarySection] = useState<PrimarySection>('dashboard');
  const [apiCatalogMode, setApiCatalogMode] = useState(false);
  const [apiSubSection, setApiSubSection] = useState<ApiSubSection>('design');
  const [environment, setEnvironment] = useState<EnvironmentId>('prod');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [darkMode, setDarkMode] = useState(false);

  // Production Auth & RBAC state (strictly enforced by Firebase Auth + Firestore)
  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [workspaceLoading, setWorkspaceLoading] = useState(false);
  const [session, setSession] = useState<AuthenticatedSession | null>(null);
  const [role, setRole] = useState<UserRole>('readonly');

  // Core Gateway state (zero dummy data — hydrated strictly from Firestore)
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [activeTenantId, setActiveTenantId] = useState<string>('');
  const [services, setServices] = useState<GatewayService[]>([]);
  const [selectedApiId, setSelectedApiId] = useState<string>('');
  const [oauthClients, setOauthClients] = useState<OAuthClientRecord[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEventRecord[]>([]);
  const [gatewayLogs, setGatewayLogs] = useState<GatewayLogEntry[]>([]);
  const [broadcastMessages, setBroadcastMessages] = useState<BroadcastMessage[]>([]);
  const [docsFocusServiceId, setDocsFocusServiceId] = useState<string | null>(null);
  const [recentlyImportedApiId, setRecentlyImportedApiId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
  }, [darkMode]);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, async (user) => {
      if (!user) {
        setFirebaseUser(null);
        setSession(null);
        setRole('readonly');
        setTenants([]);
        setActiveTenantId('');
        setServices([]);
        setSelectedApiId('');
        setOauthClients([]);
        setAuditEvents([]);
        setGatewayLogs([]);
        setBroadcastMessages([]);
        setWorkspaceLoading(false);
        setAuthReady(true);
        return;
      }

      setFirebaseUser(user);
      setWorkspaceLoading(true);

      try {
        const resolved = await resolveAuthenticatedSession(user);
        setSession(resolved);
        setRole(resolved.role);
        setAuthReady(true);

        const cloud = await fetchFirestoreWorkspace(user);
        setTenants(cloud.tenants);
        setActiveTenantId(cloud.tenants[0]?.id || '');
        setServices(cloud.services);
        setSelectedApiId(cloud.services[0]?.id || '');
        setOauthClients(cloud.oauthClients);
        setAuditEvents(cloud.auditEvents);
        setBroadcastMessages(cloud.broadcastMessages);
      } catch (err) {
        console.warn('Firestore workspace sync notice:', err);
        setAuthReady(true);
      } finally {
        setWorkspaceLoading(false);
      }
    });
    return unsub;
  }, []);

  const flashNotice = (msg: string) => {
    setNotice(msg);
    window.setTimeout(() => {
      setNotice((curr) => (curr === msg ? null : curr));
    }, 4500);
  };

  const isAdmin = role === 'admin' && Boolean(session?.canMutate) && Boolean(firebaseUser);
  const currentActor = session?.email || firebaseUser?.email || 'authenticated-user';

  const scopedServices = useMemo(() => services, [services]);

  const activeApi = useMemo(() => {
    return scopedServices.find((s) => s.id === selectedApiId) || scopedServices[0];
  }, [scopedServices, selectedApiId]);

  const appendAudit = (
    event: string,
    category: AuditEventRecord['category'],
    detail: string,
    api?: GatewayService
  ) => {
    if (!isAdmin) return;
    const record: AuditEventRecord = {
      id: `aud_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 5)}`,
      apiId: api?.id,
      apiName: api?.name,
      actor: currentActor,
      event,
      category,
      environment,
      timestamp: new Date().toLocaleTimeString(),
      detail,
    };
    setAuditEvents((prev) => [record, ...prev]);
    void saveAuditEventToFirestore(record).catch((err) =>
      console.warn('Audit event persistence warning:', err)
    );
  };

  const handleUpdateApi = (
    apiId: string,
    updater: (curr: GatewayService) => GatewayService,
    auditSummary?: string
  ) => {
    if (!isAdmin || !firebaseUser) return;
    let updatedTarget: GatewayService | undefined;
    setServices((prev) =>
      prev.map((s) => {
        if (s.id !== apiId) return s;
        const next = updater(s);
        updatedTarget = next;
        return next;
      })
    );
    if (updatedTarget) {
      void updateServicePolicyInFirestore(apiId, {
        name: updatedTarget.name,
        version: updatedTarget.version,
        description: updatedTarget.description,
        status: updatedTarget.status,
        loadBalancerAlgo: updatedTarget.loadBalancerAlgo,
        rateLimitRpm: updatedTarget.rateLimitRpm,
        rateLimitBurst: updatedTarget.rateLimitBurst,
        converterMode: updatedTarget.converterMode,
        meshMtlsEnabled: updatedTarget.meshMtlsEnabled,
        oauthRequired: updatedTarget.oauthRequired,
        pqcCipherSuite: updatedTarget.pqcCipherSuite,
      }).catch((err) => console.warn('Service update sync warning:', err));
    }
    if (auditSummary) {
      const refApi = updatedTarget || services.find((s) => s.id === apiId);
      appendAudit('API_CONFIG_UPDATED', 'PROXY', auditSummary, refApi);
      flashNotice(auditSummary);
    }
  };

  const handleDeployApi = (apiId: string) => {
    if (!isAdmin || !firebaseUser) return;
    const target = services.find((s) => s.id === apiId);
    if (!target) return;
    appendAudit(
      'API_DEPLOYED',
      'DEPLOYMENT',
      `Synced "${target.name}" (${target.entrypoints.filter((e) => e.enabled).length} entrypoints, tags: ${target.shardingTags.join(', ')}) to Rust Pingora nodes.`,
      target
    );
    flashNotice(`Deployed "${target.name}" to Rust Pingora (${environment.toUpperCase()}).`);
  };

  const handleRollbackRevision = (apiId: string, revisionLabel: string) => {
    if (!isAdmin || !firebaseUser) return;
    const target = services.find((s) => s.id === apiId);
    if (!target) return;
    appendAudit(
      'API_ROLLBACK',
      'DEPLOYMENT',
      `Rolled back Pingora configuration for "${target.name}" to ${revisionLabel}.`,
      target
    );
    flashNotice(`Rolled back "${target.name}" to ${revisionLabel}.`);
  };

  const handleAddTenant = (draft: Omit<Tenant, 'id' | 'ownerUid' | 'createdAtIso'>) => {
    if (!isAdmin || !firebaseUser) return;
    const created: Tenant = {
      ...draft,
      id: `ten_${draft.slug.replace(/-/g, '_')}_${Date.now().toString(36).slice(-4)}`,
      ownerUid: firebaseUser.uid,
      createdAtIso: new Date().toISOString(),
    };
    setTenants((prev) => [created, ...prev]);
    setActiveTenantId(created.id);
    void saveTenantToFirestore(created, firebaseUser).catch((err) =>
      console.warn('Tenant persistence warning:', err)
    );
    appendAudit('TENANT_CREATED', 'PORTAL', `Provisioned tenant "${created.name}" (/t/${created.slug}).`);
    flashNotice(`Tenant "${created.name}" provisioned with prefix /t/${created.slug}.`);
  };

  const handleRegisterService = (service: GatewayService) => {
    if (!isAdmin || !firebaseUser) return;
    const withOwner: GatewayService = {
      ...service,
      ownerUid: firebaseUser.uid,
    };
    setServices((prev) => [withOwner, ...prev]);
    setSelectedApiId(withOwner.id);
    void saveServiceToFirestore(withOwner, firebaseUser).catch((err) =>
      console.warn('Service persistence warning:', err)
    );
    appendAudit(
      'OPENAPI_IMPORTED',
      'DEPLOYMENT',
      `Auto-mapped ${service.routes.length} routes from OpenAPI spec into ${service.contextPath}.`,
      withOwner
    );
    flashNotice(`Auto-mapped "${service.name}" (${service.routes.length} routes) to gateway & tenant docs.`);
  };

  const handleToggleServiceStatus = (serviceId: string) => {
    if (!isAdmin || !firebaseUser) return;
    setServices((prev) =>
      prev.map((s) => {
        if (s.id !== serviceId) return s;
        const nextStatus = s.status === 'active' ? 'paused' : 'active';
        void updateServicePolicyInFirestore(serviceId, { status: nextStatus }).catch((err) =>
          console.warn('Status sync warning:', err)
        );
        appendAudit(
          nextStatus === 'active' ? 'API_STARTED' : 'API_STOPPED',
          'DEPLOYMENT',
          `Switched "${s.name}" runtime state to ${nextStatus}.`,
          s
        );
        return { ...s, status: nextStatus };
      })
    );
  };

  const handleDeleteService = (serviceId: string) => {
    if (!isAdmin || !firebaseUser) return;
    const target = services.find((s) => s.id === serviceId);
    setServices((prev) => {
      const remaining = prev.filter((s) => s.id !== serviceId);
      if (selectedApiId === serviceId) {
        setSelectedApiId(remaining[0]?.id || '');
      }
      return remaining;
    });
    void deleteServiceInFirestore(serviceId).catch((err) =>
      console.warn('Service delete sync warning:', err)
    );
    if (target) {
      appendAudit('API_DELETED', 'DEPLOYMENT', `Removed "${target.name}" from Pingora routing table.`, target);
    }
    flashNotice('Backend service removed from gateway routing table.');
  };

  const handleUpdateServicePolicy = (
    serviceId: string,
    patch: Partial<
      Pick<
        GatewayService,
        'rateLimitRpm' | 'rateLimitBurst' | 'converterMode' | 'loadBalancerAlgo'
      >
    >
  ) => {
    if (!isAdmin || !firebaseUser) return;
    setServices((prev) =>
      prev.map((s) => (s.id === serviceId ? { ...s, ...patch } : s))
    );
    void updateServicePolicyInFirestore(serviceId, patch).catch((err) =>
      console.warn('Policy sync warning:', err)
    );
  };

  const handleToggleNodeHealth = (serviceId: string, nodeId: string) => {
    if (!isAdmin || !firebaseUser) return;
    setServices((prev) =>
      prev.map((s) => {
        if (s.id !== serviceId) return s;
        return {
          ...s,
          upstreamNodes: s.upstreamNodes.map((n) =>
            n.id === nodeId ? { ...n, healthy: !n.healthy } : n
          ),
        };
      })
    );
  };

  const handleUpdateTenantPqc = (tenantId: string, pqcProfile: PqcProfile) => {
    if (!isAdmin || !firebaseUser) return;
    setTenants((prev) =>
      prev.map((t) => (t.id === tenantId ? { ...t, pqcProfile } : t))
    );
    void updateTenantPqcInFirestore(tenantId, pqcProfile).catch((err) =>
      console.warn('Tenant PQC sync warning:', err)
    );
    const cipherLabel =
      pqcProfile === 'strict_mlkem1024'
        ? 'TLSv1.3 / ML-KEM-1024 + ML-DSA-87'
        : pqcProfile === 'hybrid_x25519_mlkem768'
          ? 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65'
          : 'TLSv1.3 / X25519';
    setServices((prev) =>
      prev.map((s) =>
        s.tenantId === tenantId ? { ...s, pqcCipherSuite: cipherLabel } : s
      )
    );
    appendAudit('PQC_TLS_UPDATED', 'SECURITY', `Updated Post-Quantum TLS policy to ${cipherLabel}.`);
    flashNotice(`Updated Post-Quantum TLS policy to ${cipherLabel}.`);
  };

  const handleUpdateServiceMesh = (
    serviceId: string,
    patch: Partial<Pick<GatewayService, 'meshMtlsEnabled' | 'oauthRequired' | 'canaryWeightPercent'>>
  ) => {
    if (!isAdmin || !firebaseUser) return;
    setServices((prev) =>
      prev.map((s) => (s.id === serviceId ? { ...s, ...patch } : s))
    );
    const firestorePatch: Partial<Pick<GatewayService, 'meshMtlsEnabled' | 'oauthRequired'>> = {};
    if (patch.meshMtlsEnabled !== undefined) firestorePatch.meshMtlsEnabled = patch.meshMtlsEnabled;
    if (patch.oauthRequired !== undefined) firestorePatch.oauthRequired = patch.oauthRequired;
    if (Object.keys(firestorePatch).length > 0) {
      void updateServicePolicyInFirestore(serviceId, firestorePatch).catch((err) =>
        console.warn('Mesh update sync warning:', err)
      );
    }
  };

  const handleCreateOAuthClient = (client: OAuthClientRecord) => {
    if (!isAdmin || !firebaseUser) return;
    const withOwner: OAuthClientRecord = {
      ...client,
      ownerUid: firebaseUser.uid,
    };
    setOauthClients((prev) => [withOwner, ...prev]);
    void saveOAuthClientToFirestore(withOwner, firebaseUser).catch((err) =>
      console.warn('OAuth client persistence warning:', err)
    );
    appendAudit('OAUTH2_CLIENT_CREATED', 'SECURITY', `Issued OAuth2 application "${client.name}".`);
    flashNotice(`Issued OAuth2 client "${client.name}".`);
  };

  const handleRevokeOAuthClient = (clientId: string) => {
    if (!isAdmin || !firebaseUser) return;
    setOauthClients((prev) =>
      prev.map((c) => (c.id === clientId ? { ...c, status: 'revoked' } : c))
    );
    void revokeOAuthClientInFirestore(clientId).catch((err) =>
      console.warn('OAuth revoke sync warning:', err)
    );
    appendAudit('OAUTH2_CLIENT_REVOKED', 'SECURITY', `Revoked OAuth2 client ${clientId}.`);
    flashNotice('OAuth2 client revoked.');
  };

  const handleSendMessage = (draft: Omit<BroadcastMessage, 'id' | 'sentAt'>) => {
    if (!isAdmin || !firebaseUser) return;
    const created: BroadcastMessage = {
      ...draft,
      id: `msg_${Date.now().toString(36)}`,
      sentAt: new Date().toLocaleTimeString(),
    };
    setBroadcastMessages((prev) => [created, ...prev]);
    void saveBroadcastMessageToFirestore(created).catch((err) =>
      console.warn('Broadcast message persistence warning:', err)
    );
    appendAudit('BROADCAST_SENT', 'PORTAL', `Broadcast "${created.title}" to ${created.audience}.`);
    flashNotice(`Broadcast sent via ${created.channel}.`);
  };

  const handleRecordLog = (entry: GatewayLogEntry) => {
    setGatewayLogs((prev) => [entry, ...prev].slice(0, 120));
  };

  if (!authReady) {
    return (
      <div className="min-h-screen w-full bg-[#16172B] text-slate-200 flex flex-col items-center justify-center p-6">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-indigo-600 flex items-center justify-center">
            <Shield className="w-5 h-5 text-white" />
          </div>
          <div>
            <p className="text-sm font-semibold text-white">AegisGate Control Plane</p>
            <p className="text-xs text-slate-400">Verifying production authentication session...</p>
          </div>
        </div>
      </div>
    );
  }

  if (!firebaseUser) {
    return <AuthGatePage onAuthComplete={flashNotice} />;
  }

  const showApiSubRail = primarySection === 'apis' && !apiCatalogMode && Boolean(activeApi);

  const primaryRailBody = (isMobile = false) => (
    <div className="flex flex-col h-full bg-[#1D1E38] text-slate-200 select-none">
      {/* Environment Switcher */}
      <div className={`px-3 pt-3.5 pb-2.5 ${sidebarCollapsed && !isMobile ? 'px-2' : ''}`}>
        {sidebarCollapsed && !isMobile ? (
          <button
            type="button"
            onClick={() =>
              setEnvironment((curr) =>
                curr === 'prod' ? 'staging' : curr === 'staging' ? 'dev' : 'prod'
              )
            }
            title={`Environment: ${environment.toUpperCase()} (click to cycle)`}
            className="w-full h-10 rounded-lg border border-white/15 bg-[#15162B] flex items-center justify-center text-slate-200 hover:bg-white/10 transition-colors"
          >
            <Rocket className="w-4 h-4 text-indigo-300" />
          </button>
        ) : (
          <div className="rounded-lg border border-white/15 bg-[#16172E] px-3 py-2">
            <label
              htmlFor={isMobile ? 'env-select-mobile' : 'env-select-desktop'}
              className="block text-[10px] font-medium text-slate-400 leading-none mb-1"
            >
              Environment
            </label>
            <div className="flex items-center gap-2">
              <Rocket className="w-3.5 h-3.5 text-rose-300 shrink-0" />
              <select
                id={isMobile ? 'env-select-mobile' : 'env-select-desktop'}
                value={environment}
                onChange={(e) => setEnvironment(e.target.value as EnvironmentId)}
                className="w-full bg-transparent text-xs font-semibold text-white focus:outline-none cursor-pointer"
              >
                <option value="prod" className="bg-[#1D1E38] text-white">
                  Prod
                </option>
                <option value="staging" className="bg-[#1D1E38] text-white">
                  Staging
                </option>
                <option value="dev" className="bg-[#1D1E38] text-white">
                  Dev
                </option>
              </select>
            </div>
          </div>
        )}
      </div>

      {/* Primary Gravitee Navigation */}
      <nav aria-label="Primary console navigation" className="flex-1 px-2.5 py-2 space-y-1 overflow-y-auto">
        {PRIMARY_NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = primarySection === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setPrimarySection(item.id);
                if (item.id === 'apis') {
                  setApiCatalogMode(false);
                }
                if (isMobile) setMobileMenuOpen(false);
              }}
              aria-current={isActive ? 'page' : undefined}
              title={sidebarCollapsed && !isMobile ? item.label : undefined}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-[13px] font-medium transition-colors whitespace-nowrap ${
                isActive
                  ? 'bg-[#464762] text-white shadow-xs'
                  : 'text-slate-300 hover:bg-white/10 hover:text-white'
              } ${sidebarCollapsed && !isMobile ? 'justify-center px-0' : ''}`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              {(!sidebarCollapsed || isMobile) && <span>{item.label}</span>}
            </button>
          );
        })}
      </nav>

      {/* Bottom Organization & Collapse Menu */}
      <div className="border-t border-white/10 px-2.5 py-3 space-y-2">
        <button
          type="button"
          onClick={() => {
            setPrimarySection('settings');
            if (isMobile) setMobileMenuOpen(false);
          }}
          title="Organization & Role Settings"
          className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-[13px] font-medium transition-colors ${
            primarySection === 'settings'
              ? 'bg-[#464762] text-white'
              : 'text-slate-300 hover:bg-white/10 hover:text-white'
          } ${sidebarCollapsed && !isMobile ? 'justify-center px-0' : ''}`}
        >
          <span className="inline-flex items-center gap-2.5 min-w-0">
            <Building2 className="w-4 h-4 shrink-0" />
            {(!sidebarCollapsed || isMobile) && <span className="truncate">Organization</span>}
          </span>
          {(!sidebarCollapsed || isMobile) && (
            <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-white/10 text-indigo-200 shrink-0">
              {role}
            </span>
          )}
        </button>

        {!isMobile && (
          <button
            type="button"
            onClick={() => setSidebarCollapsed((c) => !c)}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg border border-white/15 text-xs font-medium text-slate-300 hover:bg-white/10 hover:text-white transition-colors whitespace-nowrap"
          >
            {sidebarCollapsed ? (
              <ChevronsRight className="w-4 h-4" />
            ) : (
              <>
                <ChevronsLeft className="w-4 h-4" />
                <span>Collapse menu</span>
              </>
            )}
          </button>
        )}
      </div>
    </div>
  );

  const apiInnerRailBody = (isMobile = false) =>
    activeApi ? (
      <div className="flex flex-col h-full bg-[#121329] text-slate-200 border-r border-white/10 select-none">
        {/* API Header & Quick Selector */}
        <div className="px-4 pt-3.5 pb-3 border-b border-white/10 space-y-2.5">
          <div className="flex items-center gap-2">
            <div className="flex items-center gap-1.5 shrink-0">
              <span
                title={activeApi.status === 'active' ? 'API Started' : 'API Paused'}
                className={`w-4 h-4 rounded-full border flex items-center justify-center text-[9px] font-bold ${
                  activeApi.status === 'active'
                    ? 'border-rose-400/80 text-rose-300'
                    : 'border-amber-400/80 text-amber-300'
                }`}
              >
                {activeApi.status === 'active' ? '■' : '‖'}
              </span>
              <RefreshCw
                aria-hidden="true"
                className="w-3.5 h-3.5 text-amber-400"
              />
              <Cloud
                aria-hidden="true"
                className="w-3.5 h-3.5 text-slate-300"
              />
            </div>
            <span className="text-white/25">|</span>
            <select
              aria-label="Select API to configure"
              value={activeApi.id}
              onChange={(e) => setSelectedApiId(e.target.value)}
              className="flex-1 min-w-0 bg-transparent text-xs font-semibold text-white focus:outline-none cursor-pointer truncate"
            >
              {scopedServices.map((svc) => (
                <option key={svc.id} value={svc.id} className="bg-[#121329] text-white">
                  {svc.name}
                </option>
              ))}
            </select>
          </div>

          <button
            type="button"
            onClick={() => {
              setApiCatalogMode(true);
              if (isMobile) setMobileMenuOpen(false);
            }}
            className="w-full inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-md border border-white/15 bg-white/5 hover:bg-white/10 text-[11px] font-medium text-indigo-200 transition-colors"
          >
            <FileJson className="w-3.5 h-3.5 shrink-0" />
            <span>{isAdmin ? 'All APIs & Import OpenAPI' : 'All APIs Catalog'}</span>
          </button>
        </div>

        {/* Exact Gravitee Contextual API Menu */}
        <nav aria-label="API configuration navigation" className="flex-1 px-2.5 py-3 overflow-y-auto space-y-4">
          <div>
            <button
              type="button"
              onClick={() => {
                setApiSubSection('design');
                if (isMobile) setMobileMenuOpen(false);
              }}
              className={`w-full text-left px-3 py-2 rounded-lg text-[13px] font-medium transition-colors ${
                apiSubSection === 'design'
                  ? 'bg-[#3D3E5B] text-white'
                  : 'text-slate-200 hover:bg-white/10 hover:text-white'
              }`}
            >
              Design
            </button>
          </div>

          {API_NAV_GROUPS.map((group) => (
            <div key={group.heading} className="space-y-1">
              <p className="px-3 text-[11px] font-medium text-slate-400/80">
                {group.heading}
              </p>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const isActive =
                    apiSubSection === item.id &&
                    !(group.heading === 'Notifications' && item.id === 'analytics_alerts');
                  return (
                    <button
                      key={`${group.heading}-${item.label}`}
                      type="button"
                      onClick={() => {
                        setApiSubSection(item.id);
                        if (isMobile) setMobileMenuOpen(false);
                      }}
                      className={`w-full text-left pl-5 pr-3 py-1.5 rounded-lg text-[13px] font-medium transition-colors ${
                        isActive
                          ? 'bg-[#3D3E5B] text-white'
                          : 'text-slate-200 hover:bg-white/10 hover:text-white'
                      }`}
                    >
                      {item.label}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>
      </div>
    ) : null;

  return (
    <div className="min-h-screen flex flex-col bg-[#F7F8FA] dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Top Global Header Bar (Gravitee 1:1 #1B1C32) */}
      <header className="h-14 sticky top-0 z-30 bg-[#1B1C32] text-white border-b border-white/10 px-3 sm:px-4 flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2.5 sm:gap-3.5 min-w-0">
          <button
            type="button"
            onClick={() => setMobileMenuOpen(true)}
            aria-label="Open navigation menu"
            className="lg:hidden p-1.5 rounded-lg text-slate-300 hover:bg-white/10 hover:text-white shrink-0"
          >
            <Menu className="w-5 h-5" />
          </button>

          {/* Compact Brand Glyph */}
          <button
            type="button"
            onClick={() => {
              setPrimarySection('apis');
              setApiCatalogMode(false);
              setApiSubSection('proxy_general');
            }}
            aria-label="AegisGate Home"
            className="flex items-center gap-2 font-bold text-base tracking-tight text-white shrink-0"
          >
            <span className="w-7 h-7 rounded-lg bg-indigo-500/20 border border-indigo-400/40 flex items-center justify-center font-mono text-sm text-white">
              A
            </span>
          </button>

          {/* Gravitee "API Management" Blue-Slate Pill */}
          <button
            type="button"
            onClick={() => {
              setPrimarySection('apis');
              setApiCatalogMode(false);
            }}
            className={`inline-flex items-center gap-1.5 sm:gap-2 px-2.5 sm:px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
              primarySection !== 'developer_portal'
                ? 'bg-[#2C5286] text-white'
                : 'bg-white/10 text-slate-200 hover:bg-white/15'
            }`}
          >
            <Settings className="w-3.5 h-3.5 shrink-0" />
            <span className="hidden sm:inline">API Management</span>
            <span className="sm:hidden">APIM</span>
          </button>

          {/* Gravitee "Developers portal ↗" Link */}
          <button
            type="button"
            onClick={() => setPrimarySection('developer_portal')}
            className={`inline-flex items-center gap-1.5 px-2 sm:px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              primarySection === 'developer_portal'
                ? 'bg-indigo-600 text-white'
                : 'text-slate-200 hover:text-white hover:bg-white/10'
            }`}
          >
            <span className="hidden sm:inline">Developers portal</span>
            <span className="sm:hidden">Portal</span>
            <ExternalLink className="w-3.5 h-3.5 opacity-80 shrink-0" />
          </button>
        </div>

        {/* Right Utility Icons (Help, Theme, Notifications, Profile/Auth) */}
        <div className="flex items-center gap-1 sm:gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setPrimarySection('gateways')}
            aria-label="Rust Pingora Architecture & CI/CD Blueprint"
            title="Rust Pingora Engine & CI/CD Docs"
            className="hidden sm:inline-flex p-2 rounded-full text-slate-300 hover:text-white hover:bg-white/10 transition-colors"
          >
            <HelpCircle className="w-4 h-4" />
          </button>

          <button
            type="button"
            onClick={() => setDarkMode((d) => !d)}
            aria-label={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}
            title={darkMode ? 'Light mode' : 'Dark mode'}
            className="p-2 rounded-full text-slate-300 hover:text-white hover:bg-white/10 transition-colors"
          >
            {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>

          <button
            type="button"
            onClick={() => setPrimarySection('messages')}
            aria-label="Broadcast Messages & Notifications"
            title="Messages & Notifications"
            className="hidden sm:inline-flex p-2 rounded-full text-slate-300 hover:text-white hover:bg-white/10 transition-colors"
          >
            <Bell className="w-4 h-4" />
          </button>

          <div className="flex items-center gap-1.5 pl-1">
            <button
              type="button"
              onClick={() => setPrimarySection('settings')}
              title={`${session?.email || firebaseUser.email || 'Authenticated User'} (${isAdmin ? 'Administrator' : 'Read-Only'})`}
              className="flex items-center gap-2 px-2.5 py-1 rounded-full bg-white/10 hover:bg-white/15 text-xs font-medium text-white transition-colors"
            >
              <span
                className={`w-6 h-6 rounded-full flex items-center justify-center text-[11px] font-semibold ${
                  isAdmin ? 'bg-indigo-500' : 'bg-amber-600'
                }`}
              >
                {(session?.displayName || firebaseUser.email || 'U').slice(0, 1).toUpperCase()}
              </span>
              <span className="hidden md:inline max-w-[130px] truncate">
                {session?.displayName || firebaseUser.email}
              </span>
              <span
                className={`hidden sm:inline text-[10px] font-mono uppercase px-1.5 py-0.5 rounded ${
                  isAdmin
                    ? 'bg-indigo-500/30 text-indigo-200'
                    : 'bg-amber-500/25 text-amber-200'
                }`}
              >
                {isAdmin ? 'Admin' : 'Read-Only'}
              </span>
            </button>
            <button
              type="button"
              onClick={() => {
                void logoutUser();
              }}
              aria-label="Sign out"
              title="Sign out"
              className="p-1.5 rounded-full text-slate-300 hover:text-white hover:bg-white/10 transition-colors"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </header>

      {/* Strict Read-Only Session Notice Bar for Google SSO Viewers */}
      {!isAdmin && (
        <div
          data-testid="readonly-session-banner"
          className="bg-amber-50 dark:bg-amber-950/50 border-b border-amber-200 dark:border-amber-900/70 px-4 py-2 text-xs text-amber-900 dark:text-amber-200 flex items-center justify-center gap-2 text-center"
        >
          <Eye className="w-3.5 h-3.5 shrink-0 text-amber-700 dark:text-amber-400" />
          <span>
            <strong>Read-Only Session (Google SSO)</strong> — View-only access enforced. Creating, editing, revoking, and deploying are restricted to Platform Administrators.
          </span>
        </div>
      )}

      {/* Main Body below Top Bar */}
      <div className="flex-1 flex min-h-0">
        {/* Desktop Primary Rail */}
        <aside
          className={`hidden lg:block shrink-0 sticky top-14 h-[calc(100vh-3.5rem)] transition-[width] duration-150 ${
            sidebarCollapsed ? 'w-16' : 'w-56'
          }`}
        >
          {primaryRailBody(false)}
        </aside>

        {/* Desktop Contextual Inner API Rail */}
        {showApiSubRail && (
          <aside className="hidden lg:block w-56 shrink-0 sticky top-14 h-[calc(100vh-3.5rem)]">
            {apiInnerRailBody(false)}
          </aside>
        )}

        {/* Mobile Combined Drawer */}
        {mobileMenuOpen && (
          <div className="fixed inset-0 z-50 lg:hidden flex">
            <div
              className="fixed inset-0 bg-slate-950/60"
              onClick={() => setMobileMenuOpen(false)}
              aria-hidden="true"
            />
            <div className="relative z-10 flex h-full max-w-[92vw] shadow-2xl">
              <div className="w-52 h-full">{primaryRailBody(true)}</div>
              {showApiSubRail && <div className="w-52 h-full">{apiInnerRailBody(true)}</div>}
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="absolute top-2.5 right-2.5 p-1.5 rounded-md bg-white/10 text-white hover:bg-white/20"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}

        {/* Right Content Canvas */}
        <main className="flex-1 min-w-0 flex flex-col">
          {/* Mobile Contextual API Bar (when editing an API on small viewports) */}
          {showApiSubRail && activeApi && (
            <div className="lg:hidden bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {activeApi.name}
                </span>
              </div>
              <div className="flex items-center gap-2">
                <select
                  aria-label="API section"
                  value={apiSubSection}
                  onChange={(e) => setApiSubSection(e.target.value as ApiSubSection)}
                  className="px-2.5 py-1 text-xs rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                >
                  <option value="design">Design (Policy Studio)</option>
                  <option value="portal_general">Portal · General</option>
                  <option value="portal_plans">Portal · Plans</option>
                  <option value="portal_docs">Portal · Documentation</option>
                  <option value="portal_access">Portal · User &amp; Group Access</option>
                  <option value="proxy_general">Proxy · General</option>
                  <option value="proxy_backend">Proxy · Backend Services</option>
                  <option value="analytics_overview">Analytics · Overview</option>
                  <option value="analytics_logs">Analytics · Logs</option>
                  <option value="analytics_paths">Analytics · Path mappings</option>
                  <option value="analytics_alerts">Analytics · Alerts</option>
                  <option value="audit_log">Audit · Audit</option>
                  <option value="audit_history">Audit · History</option>
                  <option value="audit_events">Audit · Events</option>
                  <option value="notifications">Notifications</option>
                </select>
                {isAdmin && (
                  <button
                    type="button"
                    onClick={() => setApiCatalogMode(true)}
                    className="px-2.5 py-1 text-xs font-medium rounded-md border border-indigo-200 dark:border-indigo-800 text-indigo-700 dark:text-indigo-300 whitespace-nowrap"
                  >
                    Import OpenAPI
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Non-blocking Status Confirmation Notice */}
          {notice && (
            <div
              role="status"
              className="mx-4 sm:mx-8 mt-4 px-4 py-2.5 text-xs font-medium rounded-lg border border-indigo-200 dark:border-indigo-900 bg-indigo-50 dark:bg-indigo-950/40 text-indigo-900 dark:text-indigo-200 flex items-center justify-between gap-3"
            >
              <span>{notice}</span>
              <button
                type="button"
                onClick={() => setNotice(null)}
                aria-label="Dismiss notice"
                className="text-indigo-700 dark:text-indigo-300 hover:opacity-75"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          {/* Main Routed Workspace */}
          <div className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1320px] w-full mx-auto">
            <AnimatePresence mode="wait">
              <motion.div
                key={`${primarySection}-${apiCatalogMode ? 'catalog' : apiSubSection}-${activeApi?.id || 'none'}`}
                initial={{ opacity: 0, y: 5 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -3 }}
                transition={{ duration: 0.14, ease: [0.16, 1, 0.3, 1] }}
              >
                {workspaceLoading ? (
                  <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-12 text-center space-y-2">
                    <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                      Loading workspace from Firestore...
                    </p>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Syncing tenants, gateway services, OAuth2 clients, and audit records.
                    </p>
                  </div>
                ) : (
                  <>
                    {primarySection === 'dashboard' && (
                      <OverviewSection
                        role={role}
                        tenants={tenants}
                        activeTenantId={activeTenantId}
                        services={services}
                        onSelectTenant={setActiveTenantId}
                        onAddTenant={handleAddTenant}
                        onNavigate={setPrimarySection}
                      />
                    )}

                    {primarySection === 'apis' && (apiCatalogMode || !activeApi) && (
                      <div className="space-y-4">
                        {activeApi && (
                          <div className="flex items-center justify-between gap-3">
                            <div>
                              <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                                {isAdmin ? 'APIs & OpenAPI Auto-Mapper' : 'Published API Catalog'}
                              </h1>
                              <p className="text-xs text-slate-500 dark:text-slate-400">
                                {isAdmin
                                  ? 'Upload openapi.json to auto-register routes, or click Configure on any API to open its console.'
                                  : 'Inspect registered gateway services and their mapped endpoints.'}
                              </p>
                            </div>
                            <button
                              type="button"
                              onClick={() => setApiCatalogMode(false)}
                              className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                            >
                              Back to {activeApi.name}
                            </button>
                          </div>
                        )}
                        <ServicesOpenApiSection
                          role={role}
                          environment={environment}
                          tenants={tenants}
                          activeTenantId={activeTenantId}
                          services={services}
                          onRegisterService={handleRegisterService}
                          onRegisterAndOpenCanvas={(svc) => {
                            handleRegisterService(svc);
                            setSelectedApiId(svc.id);
                            setRecentlyImportedApiId(svc.id);
                            setApiCatalogMode(false);
                            setApiSubSection('design');
                          }}
                          onToggleServiceStatus={handleToggleServiceStatus}
                          onDeleteService={handleDeleteService}
                          onSelectApiForConfig={(serviceId) => {
                            setSelectedApiId(serviceId);
                            setApiCatalogMode(false);
                            setApiSubSection('design');
                          }}
                          onOpenDocsForService={(tenantId, serviceId) => {
                            setActiveTenantId(tenantId);
                            setDocsFocusServiceId(serviceId);
                            setPrimarySection('developer_portal');
                          }}
                        />
                      </div>
                    )}

                    {primarySection === 'apis' && !apiCatalogMode && activeApi && (
                      <>
                        {apiSubSection === 'proxy_general' && (
                          <ApiProxyGeneralSection
                            api={activeApi}
                            actorEmail={currentActor}
                            readOnly={!isAdmin}
                            onUpdateApi={handleUpdateApi}
                            onDeployApi={handleDeployApi}
                          />
                        )}

                        {apiSubSection === 'proxy_backend' && (
                          <div className="space-y-8">
                            <TrafficControlSection
                              role={role}
                              activeTenantId={activeApi.tenantId}
                              services={[activeApi]}
                              onUpdateServicePolicy={handleUpdateServicePolicy}
                              onToggleNodeHealth={handleToggleNodeHealth}
                            />
                            <MeshSecuritySection
                              role={role}
                              tenants={tenants}
                              activeTenantId={activeApi.tenantId}
                              services={[activeApi]}
                              oauthClients={oauthClients}
                              onUpdateTenantPqc={handleUpdateTenantPqc}
                              onUpdateServiceMesh={handleUpdateServiceMesh}
                              onCreateOAuthClient={handleCreateOAuthClient}
                              onRevokeOAuthClient={handleRevokeOAuthClient}
                            />
                          </div>
                        )}

                        {apiSubSection === 'design' && (
                          <PolicyStudioSection
                            api={activeApi}
                            tenant={tenants.find((t) => t.id === activeApi.tenantId) || tenants[0]}
                            allTenantServices={services.filter((s) => s.tenantId === activeApi.tenantId)}
                            readOnly={!isAdmin}
                            autoShowFlowDiagram={recentlyImportedApiId === activeApi.id}
                            onDismissAutoFlowDiagram={() => setRecentlyImportedApiId(null)}
                            onUpdateApi={handleUpdateApi}
                            onDeployApi={handleDeployApi}
                            onOpenAutoCanvasBuilder={isAdmin ? () => setApiCatalogMode(true) : undefined}
                          />
                        )}

                        {(apiSubSection === 'portal_general' ||
                          apiSubSection === 'portal_plans' ||
                          apiSubSection === 'portal_access') && (
                          <ApiDesignPlansSection
                            mode={apiSubSection}
                            api={activeApi}
                            readOnly={!isAdmin}
                            onUpdateApi={handleUpdateApi}
                            onOpenTrafficTools={() => setApiSubSection('proxy_backend')}
                          />
                        )}

                        {apiSubSection === 'portal_docs' && (
                          <InteractiveDocsPortal
                            role={role}
                            tenants={tenants}
                            activeTenantId={activeApi.tenantId}
                            services={services}
                            initialServiceId={activeApi.id}
                            onSelectTenant={setActiveTenantId}
                            onRecordLog={handleRecordLog}
                          />
                        )}

                        {(apiSubSection === 'analytics_overview' ||
                          apiSubSection === 'analytics_logs' ||
                          apiSubSection === 'analytics_paths' ||
                          apiSubSection === 'analytics_alerts' ||
                          apiSubSection === 'audit_log' ||
                          apiSubSection === 'audit_history' ||
                          apiSubSection === 'audit_events' ||
                          apiSubSection === 'notifications') && (
                          <ApiAnalyticsAuditSection
                            mode={apiSubSection}
                            api={activeApi}
                            logs={gatewayLogs}
                            auditEvents={auditEvents}
                            readOnly={!isAdmin}
                            onUpdateApi={handleUpdateApi}
                            onRollbackRevision={handleRollbackRevision}
                          />
                        )}
                      </>
                    )}

                    {primarySection === 'applications' && (
                      <MeshSecuritySection
                        role={role}
                        tenants={tenants}
                        activeTenantId={activeTenantId}
                        services={services}
                        oauthClients={oauthClients}
                        onUpdateTenantPqc={handleUpdateTenantPqc}
                        onUpdateServiceMesh={handleUpdateServiceMesh}
                        onCreateOAuthClient={handleCreateOAuthClient}
                        onRevokeOAuthClient={handleRevokeOAuthClient}
                      />
                    )}

                    {primarySection === 'gateways' && (
                      <RustBlueprintSection tenants={tenants} services={services} />
                    )}

                    {(primarySection === 'audit' ||
                      primarySection === 'messages' ||
                      primarySection === 'settings') && (
                      <GlobalConsoleViews
                        mode={primarySection}
                        environment={environment}
                        role={role}
                        tenants={tenants}
                        activeTenantId={activeTenantId}
                        auditEvents={auditEvents}
                        messages={broadcastMessages}
                        onSendMessage={handleSendMessage}
                        onUpdateTenantPqc={handleUpdateTenantPqc}
                        onSelectTenant={setActiveTenantId}
                        onAddTenant={handleAddTenant}
                      />
                    )}

                    {primarySection === 'developer_portal' && (
                      <InteractiveDocsPortal
                        role={role}
                        tenants={tenants}
                        activeTenantId={activeTenantId}
                        services={services}
                        initialServiceId={docsFocusServiceId}
                        onSelectTenant={setActiveTenantId}
                        onRecordLog={handleRecordLog}
                      />
                    )}
                  </>
                )}
              </motion.div>
            </AnimatePresence>
          </div>
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <GatewayWorkspace />
    </ErrorBoundary>
  );
}
