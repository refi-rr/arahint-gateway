import React, { useEffect, useMemo, useState } from 'react';
import { onAuthStateChanged, User } from 'firebase/auth';
import { AnimatePresence, motion } from 'motion/react';
import {
  AlertCircle,
  AppWindow,
  Bell,
  Building2,
  ChevronRight,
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
  extractControlPlaneError,
  fetchPostgresWorkspace,
  getSystemMode,
  pgAppendAuditEvent,
  pgCreateBroadcastMessage,
  pgCreateOAuthClient,
  pgCreateTenant,
  pgDeleteService,
  pgDeleteTenant,
  pgRevokeOAuthClient,
  pgUpdateService,
  pgUpdateTenant,
  pgUpsertService,
  StorageMode,
} from './lib/controlPlaneApi';
import {
  auth,
  AuthenticatedSession,
  deleteServiceInFirestore,
  deleteTenantInFirestore,
  extractUserFacingFirestoreError,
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
  updateTenantStatusInFirestore,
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

const NAV_STORAGE_KEY = 'aegisgate_nav_state';
const VALID_PRIMARY_SECTIONS = new Set<PrimarySection>([
  'dashboard',
  'apis',
  'applications',
  'gateways',
  'audit',
  'messages',
  'settings',
  'developer_portal',
]);
const VALID_API_SUB_SECTIONS = new Set<ApiSubSection>([
  'design',
  'portal_general',
  'portal_plans',
  'portal_docs',
  'portal_access',
  'proxy_general',
  'proxy_backend',
  'analytics_overview',
  'analytics_logs',
  'analytics_paths',
  'analytics_alerts',
  'audit_log',
  'audit_history',
  'audit_events',
  'notifications',
]);
const VALID_ENVS = new Set<EnvironmentId>(['prod', 'staging', 'dev']);

interface SavedNavState {
  primarySection: PrimarySection;
  apiCatalogMode: boolean;
  apiSubSection: ApiSubSection;
  selectedApiId: string;
  environment: EnvironmentId;
}

function readSavedNavState(): SavedNavState {
  const fallback: SavedNavState = {
    primarySection: 'dashboard',
    apiCatalogMode: false,
    apiSubSection: 'design',
    selectedApiId: '',
    environment: 'prod',
  };
  try {
    const raw = window.localStorage.getItem(NAV_STORAGE_KEY);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw) as Partial<SavedNavState>;
    return {
      primarySection:
        parsed.primarySection && VALID_PRIMARY_SECTIONS.has(parsed.primarySection)
          ? parsed.primarySection
          : fallback.primarySection,
      apiCatalogMode: Boolean(parsed.apiCatalogMode),
      apiSubSection:
        parsed.apiSubSection && VALID_API_SUB_SECTIONS.has(parsed.apiSubSection)
          ? parsed.apiSubSection
          : fallback.apiSubSection,
      selectedApiId: typeof parsed.selectedApiId === 'string' ? parsed.selectedApiId : '',
      environment:
        parsed.environment && VALID_ENVS.has(parsed.environment)
          ? parsed.environment
          : fallback.environment,
    };
  } catch {
    return fallback;
  }
}

function GatewayWorkspace() {
  const initialNav = useMemo(() => readSavedNavState(), []);
  const [primarySection, setPrimarySection] = useState<PrimarySection>(initialNav.primarySection);
  const [apiCatalogMode, setApiCatalogMode] = useState<boolean>(initialNav.apiCatalogMode);
  const [apiSubSection, setApiSubSection] = useState<ApiSubSection>(initialNav.apiSubSection);
  const [environment, setEnvironment] = useState<EnvironmentId>(initialNav.environment);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [darkMode, setDarkMode] = useState(false);

  // Production Auth, Storage Mode & RBAC state
  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [workspaceLoading, setWorkspaceLoading] = useState(false);
  const [session, setSession] = useState<AuthenticatedSession | null>(null);
  const [role, setRole] = useState<UserRole>('readonly');
  const [storageMode, setStorageMode] = useState<StorageMode>('firestore');
  const [redisConnected, setRedisConnected] = useState(false);
  const [gatewayBaseUrl, setGatewayBaseUrl] = useState<string>(() => {
    try {
      const saved = window.localStorage.getItem('aegisgate_gateway_public_url');
      if (saved && /^https?:\/\//i.test(saved)) return saved.replace(/\/+$/, '');
    } catch {
      // ignore storage errors
    }
    return 'https://api-gateway.arahint.id';
  });

  // Core Gateway state (zero dummy data — hydrated strictly from Firestore)
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [activeTenantId, setActiveTenantId] = useState<string>(() => {
    try {
      return window.localStorage.getItem('aegisgate_tenant_filter') || 'all';
    } catch {
      return 'all';
    }
  });
  const [services, setServices] = useState<GatewayService[]>([]);
  const [selectedApiId, setSelectedApiId] = useState<string>(initialNav.selectedApiId);
  const [oauthClients, setOauthClients] = useState<OAuthClientRecord[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEventRecord[]>([]);
  const [gatewayLogs, setGatewayLogs] = useState<GatewayLogEntry[]>([]);
  const [broadcastMessages, setBroadcastMessages] = useState<BroadcastMessage[]>([]);
  const [docsFocusServiceId, setDocsFocusServiceId] = useState<string | null>(null);
  const [recentlyImportedApiId, setRecentlyImportedApiId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorNotice, setErrorNotice] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
  }, [darkMode]);

  useEffect(() => {
    try {
      window.localStorage.setItem('aegisgate_tenant_filter', activeTenantId || 'all');
    } catch {
      // ignore storage errors
    }
  }, [activeTenantId]);

  useEffect(() => {
    try {
      window.localStorage.setItem(
        NAV_STORAGE_KEY,
        JSON.stringify({
          primarySection,
          apiCatalogMode,
          apiSubSection,
          selectedApiId,
          environment,
        })
      );
    } catch {
      // ignore storage errors
    }
  }, [primarySection, apiCatalogMode, apiSubSection, selectedApiId, environment]);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, async (user) => {
      if (!user) {
        setFirebaseUser(null);
        setSession(null);
        setRole('readonly');
        setTenants([]);
        setActiveTenantId('all');
        setServices([]);
        setSelectedApiId('');
        setOauthClients([]);
        setAuditEvents([]);
        setGatewayLogs([]);
        setBroadcastMessages([]);
        setErrorNotice(null);
        setWorkspaceLoading(false);
        setAuthReady(true);
        return;
      }

      setFirebaseUser(user);
      setWorkspaceLoading(true);
      setErrorNotice(null);

      try {
        const modeInfo = await getSystemMode();
        setStorageMode(modeInfo.mode);
        setRedisConnected(modeInfo.redisConnected);
        if (modeInfo.gatewayPublicUrl) {
          setGatewayBaseUrl((prev) => {
            try {
              const saved = window.localStorage.getItem('aegisgate_gateway_public_url');
              if (saved && /^https?:\/\//i.test(saved)) return saved.replace(/\/+$/, '');
            } catch {
              // ignore storage errors
            }
            return modeInfo.gatewayPublicUrl || prev;
          });
        }

        if (modeInfo.mode === 'postgres') {
          const pgData = await fetchPostgresWorkspace(user);
          setSession({
            role: pgData.role,
            provider: pgData.provider,
            canMutate: pgData.canMutate,
            displayName:
              user.displayName ||
              user.email?.split('@')[0] ||
              (pgData.role === 'admin' ? 'Platform Admin' : 'Read-Only Viewer'),
            email: user.email || '',
          });
          setRole(pgData.role);
          setAuthReady(true);

          setTenants(pgData.tenants);
          setActiveTenantId((prev) => {
            if (prev && prev !== 'all' && pgData.tenants.some((t) => t.id === prev)) {
              return prev;
            }
            return 'all';
          });
          setServices(pgData.services);
          setSelectedApiId((prev) =>
            prev && pgData.services.some((s) => s.id === prev) ? prev : pgData.services[0]?.id || ''
          );
          setOauthClients(pgData.oauthClients);
          setAuditEvents(pgData.auditEvents);
          setBroadcastMessages(pgData.broadcastMessages);
        } else {
          if (modeInfo.postgresConfigured && !modeInfo.postgresConnected) {
            const detail = modeInfo.postgresHint
              ? ` (${modeInfo.postgresErrorCode || 'ERR'}: ${modeInfo.postgresHint})`
              : ' Check DATABASE_URL and network access, then refresh.';
            setErrorNotice(`DATABASE_URL is configured, but PostgreSQL is currently unreachable.${detail}`);
          }
          const resolved = await resolveAuthenticatedSession(user);
          setSession(resolved);
          setRole(resolved.role);
          setAuthReady(true);

          const cloud = await fetchFirestoreWorkspace(user);
          setTenants(cloud.tenants);
          setActiveTenantId((prev) => {
            if (prev && prev !== 'all' && cloud.tenants.some((t) => t.id === prev)) {
              return prev;
            }
            return 'all';
          });
          setServices(cloud.services);
          setSelectedApiId((prev) =>
            prev && cloud.services.some((s) => s.id === prev) ? prev : cloud.services[0]?.id || ''
          );
          setOauthClients(cloud.oauthClients);
          setAuditEvents(cloud.auditEvents);
          setBroadcastMessages(cloud.broadcastMessages);
        }
      } catch (err) {
        console.warn('Workspace sync notice:', err);
        setErrorNotice(
          err instanceof Error && err.message && !err.message.includes('Firebase')
            ? extractControlPlaneError(err, 'Failed to load workspace')
            : extractUserFacingFirestoreError(err, 'Failed to load workspace')
        );
        setAuthReady(true);
      } finally {
        setWorkspaceLoading(false);
      }
    });
    return unsub;
  }, []);

  const flashNotice = (msg: string) => {
    setErrorNotice(null);
    setNotice(msg);
    window.setTimeout(() => {
      setNotice((curr) => (curr === msg ? null : curr));
    }, 4500);
  };

  const flashError = (msg: string) => {
    setNotice(null);
    setErrorNotice(msg);
  };

  const isAdmin = role === 'admin' && Boolean(session?.canMutate) && Boolean(firebaseUser);
  const currentActor = session?.email || firebaseUser?.email || 'authenticated-user';

  const tenantMap = useMemo(() => {
    const map = new Map<string, Tenant>();
    tenants.forEach((t) => map.set(t.id, t));
    return map;
  }, [tenants]);

  const isAllTenantsView = !activeTenantId || activeTenantId === 'all';
  const activeFilterTenant = !isAllTenantsView ? tenantMap.get(activeTenantId) : undefined;

  const scopedServices = useMemo(() => {
    if (isAllTenantsView) return services;
    return services.filter((s) => s.tenantId === activeTenantId);
  }, [services, activeTenantId, isAllTenantsView]);

  const activeApi = useMemo(() => {
    return scopedServices.find((s) => s.id === selectedApiId) || scopedServices[0];
  }, [scopedServices, selectedApiId]);

  const appendAudit = (
    event: string,
    category: AuditEventRecord['category'],
    detail: string,
    api?: GatewayService,
    persistRemote = true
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
    if (!persistRemote) return;
    if (storageMode === 'postgres' && firebaseUser) {
      void pgAppendAuditEvent(firebaseUser, record, api?.tenantId || null).catch((err) =>
        console.warn('Audit event persistence warning:', err)
      );
    } else {
      void saveAuditEventToFirestore(record).catch((err) =>
        console.warn('Audit event persistence warning:', err)
      );
    }
  };

  const handleUpdateApi = (
    apiId: string,
    updater: (curr: GatewayService) => GatewayService,
    auditSummary?: string
  ) => {
    if (!isAdmin || !firebaseUser) return;
    const current = services.find((s) => s.id === apiId);
    if (!current) return;
    const updatedTarget = updater(current);
    setServices((prev) => prev.map((s) => (s.id === apiId ? updatedTarget : s)));

    const scalarPatch = {
      name: updatedTarget.name,
      version: updatedTarget.version,
      description: updatedTarget.description,
      contextPath: updatedTarget.contextPath,
      status: updatedTarget.status,
      upstreamBaseUrl: updatedTarget.upstreamBaseUrl,
      loadBalancerAlgo: updatedTarget.loadBalancerAlgo,
      rateLimitRpm: updatedTarget.rateLimitRpm,
      rateLimitBurst: updatedTarget.rateLimitBurst,
      converterMode: updatedTarget.converterMode,
      meshMtlsEnabled: updatedTarget.meshMtlsEnabled,
      oauthRequired: updatedTarget.oauthRequired,
      pqcCipherSuite: updatedTarget.pqcCipherSuite,
    };

    if (storageMode === 'postgres') {
      const fullPatch = {
        ...scalarPatch,
        policyFlows: updatedTarget.policyFlows,
        cors: updatedTarget.cors,
        routes: updatedTarget.routes,
        ...(updatedTarget.productionPolicy
          ? { productionPolicy: updatedTarget.productionPolicy }
          : {}),
        uiConfig: {
          plans: updatedTarget.plans,
          virtualHostMode: updatedTarget.virtualHostMode,
          virtualHosts: updatedTarget.virtualHosts,
          entrypoints: updatedTarget.entrypoints,
          subscriptionEntrypoints: updatedTarget.subscriptionEntrypoints,
          deadLetter: updatedTarget.deadLetter,
          responseTemplates: updatedTarget.responseTemplates,
          members: updatedTarget.members,
          pathMappings: updatedTarget.pathMappings,
          alerts: updatedTarget.alerts,
          flowExecutionMode: updatedTarget.flowExecutionMode,
          apiResources: updatedTarget.apiResources,
          apiProperties: updatedTarget.apiProperties,
          visibility: updatedTarget.visibility,
          lifecycleState: updatedTarget.lifecycleState,
          shardingTags: updatedTarget.shardingTags,
          policyFlow: updatedTarget.policyFlow,
          canaryWeightPercent: updatedTarget.canaryWeightPercent,
        },
      };
      void pgUpdateService(firebaseUser, apiId, fullPatch, tenants).catch((err) =>
        flashError(
          extractControlPlaneError(err, `Failed to update "${updatedTarget.name}" in PostgreSQL`)
        )
      );
    } else {
      const { upstreamBaseUrl: _omitUrl, contextPath: _omitCtx, ...fsPatch } = scalarPatch;
      void updateServicePolicyInFirestore(apiId, fsPatch).catch((err) =>
        console.warn('Service update sync warning:', err)
      );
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

  const handleAddTenant = async (
    draft: Omit<Tenant, 'id' | 'ownerUid' | 'createdAtIso'>
  ): Promise<{ ok: boolean; error?: string }> => {
    if (!isAdmin || !firebaseUser) {
      const msg = 'Administrator sign-in (Email/Password) is required to create tenants.';
      flashError(msg);
      return { ok: false, error: msg };
    }
    try {
      let savedTenant: Tenant;
      if (storageMode === 'postgres') {
        savedTenant = await pgCreateTenant(firebaseUser, draft);
      } else {
        savedTenant = {
          ...draft,
          id: `ten_${draft.slug.replace(/-/g, '_').slice(0, 40)}_${Date.now().toString(36)}`,
          ownerUid: firebaseUser.uid,
          createdAtIso: new Date().toISOString(),
        };
        await saveTenantToFirestore(savedTenant, firebaseUser);
      }
      setTenants((prev) => [...prev, savedTenant]);
      setActiveTenantId(savedTenant.id);
      appendAudit(
        'TENANT_CREATED',
        'PORTAL',
        `Provisioned tenant "${savedTenant.name}" (/t/${savedTenant.slug}).`,
        undefined,
        storageMode !== 'postgres'
      );
      flashNotice(
        `Saved tenant "${savedTenant.name}" (/t/${savedTenant.slug}) to ${
          storageMode === 'postgres' ? 'PostgreSQL (active in gateway)' : 'Firestore'
        }.`
      );
      return { ok: true };
    } catch (err) {
      const msg =
        storageMode === 'postgres'
          ? extractControlPlaneError(err, `Failed to save tenant "${draft.name}"`)
          : extractUserFacingFirestoreError(err, `Failed to save tenant "${draft.name}"`);
      flashError(msg);
      return { ok: false, error: msg };
    }
  };

  const handleToggleTenantStatus = async (tenantId: string) => {
    if (!isAdmin || !firebaseUser) return;
    const target = tenants.find((t) => t.id === tenantId);
    if (!target) return;
    const nextStatus: Tenant['status'] = target.status === 'active' ? 'suspended' : 'active';
    try {
      if (storageMode === 'postgres') {
        await pgUpdateTenant(firebaseUser, tenantId, { status: nextStatus });
      } else {
        await updateTenantStatusInFirestore(tenantId, nextStatus);
      }
      setTenants((prev) =>
        prev.map((t) => (t.id === tenantId ? { ...t, status: nextStatus } : t))
      );
      appendAudit(
        nextStatus === 'active' ? 'TENANT_ACTIVATED' : 'TENANT_SUSPENDED',
        'PORTAL',
        `Switched tenant "${target.name}" runtime status to ${nextStatus}.`,
        undefined,
        storageMode !== 'postgres'
      );
      flashNotice(`Tenant "${target.name}" is now ${nextStatus === 'active' ? 'Live' : 'Suspended'}.`);
    } catch (err) {
      flashError(
        storageMode === 'postgres'
          ? extractControlPlaneError(err, `Failed to update "${target.name}"`)
          : extractUserFacingFirestoreError(err, `Failed to update "${target.name}"`)
      );
    }
  };

  const handleDeleteTenant = async (tenantId: string) => {
    if (!isAdmin || !firebaseUser) return;
    const target = tenants.find((t) => t.id === tenantId);
    if (!target) return;
    try {
      if (storageMode === 'postgres') {
        await pgDeleteTenant(firebaseUser, tenantId);
      } else {
        await deleteTenantInFirestore(tenantId);
      }
      setTenants((prev) => prev.filter((t) => t.id !== tenantId));
      setActiveTenantId((prev) => (prev === tenantId ? 'all' : prev));
      appendAudit(
        'TENANT_DELETED',
        'PORTAL',
        `Deleted empty tenant "${target.name}".`,
        undefined,
        storageMode !== 'postgres'
      );
      flashNotice(`Deleted tenant "${target.name}".`);
    } catch (err) {
      flashError(
        storageMode === 'postgres'
          ? extractControlPlaneError(err, `Failed to delete "${target.name}"`)
          : extractUserFacingFirestoreError(err, `Failed to delete "${target.name}"`)
      );
    }
  };

  const handleRegisterService = async (service: GatewayService): Promise<GatewayService | null> => {
    if (!isAdmin || !firebaseUser) return null;
    try {
      let savedService: GatewayService;
      if (storageMode === 'postgres') {
        savedService = await pgUpsertService(firebaseUser, service, environment, tenants);
      } else {
        savedService = {
          ...service,
          ownerUid: firebaseUser.uid,
        };
        await saveServiceToFirestore(savedService, firebaseUser);
      }
      setServices((prev) => [savedService, ...prev.filter((s) => s.id !== savedService.id)]);
      setSelectedApiId(savedService.id);
      appendAudit(
        'OPENAPI_IMPORTED',
        'DEPLOYMENT',
        `Auto-mapped ${savedService.routes.length} routes from OpenAPI spec into ${savedService.contextPath}.`,
        savedService,
        storageMode !== 'postgres'
      );
      flashNotice(
        `Saved "${savedService.name}" (${savedService.routes.length} routes) to ${
          storageMode === 'postgres' ? 'PostgreSQL (auto-syncing to Rust gateway)' : 'Firestore'
        }.`
      );
      return savedService;
    } catch (err) {
      flashError(
        storageMode === 'postgres'
          ? extractControlPlaneError(err, `Failed to save service "${service.name}"`)
          : extractUserFacingFirestoreError(err, `Failed to save service "${service.name}"`)
      );
      return null;
    }
  };

  const handleToggleServiceStatus = (serviceId: string) => {
    if (!isAdmin || !firebaseUser) return;
    const target = services.find((s) => s.id === serviceId);
    if (!target) return;
    const nextStatus = target.status === 'active' ? 'paused' : 'active';
    const promise =
      storageMode === 'postgres'
        ? pgUpdateService(firebaseUser, serviceId, { status: nextStatus }, tenants)
        : updateServicePolicyInFirestore(serviceId, { status: nextStatus });
    void promise
      .then(() => {
        setServices((prev) =>
          prev.map((s) => (s.id === serviceId ? { ...s, status: nextStatus } : s))
        );
        appendAudit(
          nextStatus === 'active' ? 'API_STARTED' : 'API_STOPPED',
          'DEPLOYMENT',
          `Switched "${target.name}" runtime state to ${nextStatus}.`,
          target
        );
        flashNotice(`"${target.name}" is now ${nextStatus}.`);
      })
      .catch((err) =>
        flashError(
          storageMode === 'postgres'
            ? extractControlPlaneError(err, `Failed to toggle status for "${target.name}"`)
            : extractUserFacingFirestoreError(err, `Failed to toggle status for "${target.name}"`)
        )
      );
  };

  const handleDeleteService = (serviceId: string) => {
    if (!isAdmin || !firebaseUser) return;
    const target = services.find((s) => s.id === serviceId);
    const promise =
      storageMode === 'postgres'
        ? pgDeleteService(firebaseUser, serviceId)
        : deleteServiceInFirestore(serviceId);
    void promise
      .then(() => {
        setServices((prev) => {
          const remaining = prev.filter((s) => s.id !== serviceId);
          if (selectedApiId === serviceId) {
            setSelectedApiId(remaining[0]?.id || '');
          }
          return remaining;
        });
        if (target) {
          appendAudit(
            'API_DELETED',
            'DEPLOYMENT',
            `Removed "${target.name}" from Pingora routing table.`,
            target,
            storageMode !== 'postgres'
          );
        }
        flashNotice('Backend service removed from gateway routing table.');
      })
      .catch((err) =>
        flashError(
          storageMode === 'postgres'
            ? extractControlPlaneError(err, 'Failed to delete service')
            : extractUserFacingFirestoreError(err, 'Failed to delete service')
        )
      );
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
    if (storageMode === 'postgres') {
      void pgUpdateService(firebaseUser, serviceId, patch, tenants).catch((err) =>
        flashError(extractControlPlaneError(err, 'Failed to update service policy'))
      );
    } else {
      void updateServicePolicyInFirestore(serviceId, patch).catch((err) =>
        console.warn('Policy sync warning:', err)
      );
    }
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

  const handleUpdateTenantPqc = async (tenantId: string, pqcProfile: PqcProfile) => {
    if (!isAdmin || !firebaseUser) return;
    try {
      if (storageMode === 'postgres') {
        await pgUpdateTenant(firebaseUser, tenantId, { pqcProfile });
      } else {
        await updateTenantPqcInFirestore(tenantId, pqcProfile);
      }
      setTenants((prev) =>
        prev.map((t) => (t.id === tenantId ? { ...t, pqcProfile } : t))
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
      appendAudit(
        'PQC_TLS_UPDATED',
        'SECURITY',
        `Updated Post-Quantum TLS policy to ${cipherLabel}.`,
        undefined,
        storageMode !== 'postgres'
      );
      flashNotice(`Updated Post-Quantum TLS policy to ${cipherLabel}.`);
    } catch (err) {
      flashError(
        storageMode === 'postgres'
          ? extractControlPlaneError(err, 'Failed to update PQC TLS policy')
          : extractUserFacingFirestoreError(err, 'Failed to update PQC TLS policy')
      );
    }
  };

  const handleUpdateServiceMesh = (
    serviceId: string,
    patch: Partial<Pick<GatewayService, 'meshMtlsEnabled' | 'oauthRequired' | 'canaryWeightPercent'>>
  ) => {
    if (!isAdmin || !firebaseUser) return;
    setServices((prev) =>
      prev.map((s) => (s.id === serviceId ? { ...s, ...patch } : s))
    );
    const persistPatch: Partial<Pick<GatewayService, 'meshMtlsEnabled' | 'oauthRequired'>> = {};
    if (patch.meshMtlsEnabled !== undefined) persistPatch.meshMtlsEnabled = patch.meshMtlsEnabled;
    if (patch.oauthRequired !== undefined) persistPatch.oauthRequired = patch.oauthRequired;
    if (Object.keys(persistPatch).length > 0) {
      const promise =
        storageMode === 'postgres'
          ? pgUpdateService(firebaseUser, serviceId, persistPatch, tenants)
          : updateServicePolicyInFirestore(serviceId, persistPatch);
      void promise.catch((err) =>
        flashError(
          storageMode === 'postgres'
            ? extractControlPlaneError(err, 'Failed to update mesh policy')
            : extractUserFacingFirestoreError(err, 'Failed to update mesh policy')
        )
      );
    }
  };

  const handleCreateOAuthClient = async (payload: {
    tenantId: string;
    name: string;
    grantTypes: string[];
    scopes: string[];
  }): Promise<{ client: OAuthClientRecord; clientSecret?: string } | null> => {
    if (!isAdmin || !firebaseUser) return null;
    try {
      let savedClient: OAuthClientRecord;
      let returnedSecret: string | undefined;
      if (storageMode === 'postgres') {
        const res = await pgCreateOAuthClient(firebaseUser, payload);
        savedClient = res.client;
        returnedSecret = res.clientSecret;
      } else {
        const randBytes = new Uint8Array(12);
        window.crypto.getRandomValues(randBytes);
        const randHex = Array.from(randBytes)
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
        returnedSecret = `ag_sec_${randHex}`;
        savedClient = {
          id: `oauth_${Date.now().toString(36)}`,
          tenantId: payload.tenantId,
          ownerUid: firebaseUser.uid,
          name: payload.name,
          clientIdPublic: `ag_cli_${randHex.slice(0, 10)}`,
          secretPrefix: returnedSecret.slice(0, 12),
          grantTypes: payload.grantTypes,
          scopes: payload.scopes,
          status: 'active',
          createdAtIso: new Date().toISOString(),
        };
        await saveOAuthClientToFirestore(savedClient, firebaseUser);
      }
      setOauthClients((prev) => [savedClient, ...prev]);
      appendAudit(
        'OAUTH2_CLIENT_CREATED',
        'SECURITY',
        `Issued OAuth2 application "${savedClient.name}".`,
        undefined,
        storageMode !== 'postgres'
      );
      flashNotice(`Issued OAuth2 client "${savedClient.name}".`);
      return { client: savedClient, clientSecret: returnedSecret };
    } catch (err) {
      flashError(
        storageMode === 'postgres'
          ? extractControlPlaneError(err, `Failed to save OAuth2 client "${payload.name}"`)
          : extractUserFacingFirestoreError(err, `Failed to save OAuth2 client "${payload.name}"`)
      );
      return null;
    }
  };

  const handleRevokeOAuthClient = async (clientId: string) => {
    if (!isAdmin || !firebaseUser) return;
    try {
      if (storageMode === 'postgres') {
        await pgRevokeOAuthClient(firebaseUser, clientId);
      } else {
        await revokeOAuthClientInFirestore(clientId);
      }
      setOauthClients((prev) =>
        prev.map((c) => (c.id === clientId ? { ...c, status: 'revoked' } : c))
      );
      appendAudit(
        'OAUTH2_CLIENT_REVOKED',
        'SECURITY',
        `Revoked OAuth2 client ${clientId}.`,
        undefined,
        storageMode !== 'postgres'
      );
      flashNotice('OAuth2 client revoked.');
    } catch (err) {
      flashError(
        storageMode === 'postgres'
          ? extractControlPlaneError(err, 'Failed to revoke OAuth2 client')
          : extractUserFacingFirestoreError(err, 'Failed to revoke OAuth2 client')
      );
    }
  };

  const handleSendMessage = async (draft: Omit<BroadcastMessage, 'id' | 'sentAt'>) => {
    if (!isAdmin || !firebaseUser) return;
    try {
      let savedMsg: BroadcastMessage;
      if (storageMode === 'postgres') {
        savedMsg = await pgCreateBroadcastMessage(firebaseUser, draft);
      } else {
        savedMsg = {
          ...draft,
          id: `msg_${Date.now().toString(36)}`,
          sentAt: new Date().toLocaleTimeString(),
        };
        await saveBroadcastMessageToFirestore(savedMsg);
      }
      setBroadcastMessages((prev) => [savedMsg, ...prev]);
      appendAudit(
        'BROADCAST_SENT',
        'PORTAL',
        `Broadcast "${savedMsg.title}" to ${savedMsg.audience}.`,
        undefined,
        storageMode !== 'postgres'
      );
      flashNotice(`Broadcast sent via ${savedMsg.channel}.`);
    } catch (err) {
      flashError(
        storageMode === 'postgres'
          ? extractControlPlaneError(err, 'Failed to send broadcast message')
          : extractUserFacingFirestoreError(err, 'Failed to send broadcast message')
      );
    }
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
            <p className="text-sm font-semibold text-white">Arahint Gateway Control Plane</p>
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
      {/* Environment & Tenant View Switchers */}
      <div className={`px-3 pt-3.5 pb-2.5 space-y-2 ${sidebarCollapsed && !isMobile ? 'px-2' : ''}`}>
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
          <>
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

            <div className="rounded-lg border border-white/15 bg-[#16172E] px-3 py-2">
              <label
                htmlFor={isMobile ? 'tenant-filter-mobile' : 'tenant-filter-desktop'}
                className="flex items-center justify-between text-[10px] font-medium text-slate-400 leading-none mb-1"
              >
                <span>Tenant View</span>
                <span className="font-mono text-emerald-300/90">all live</span>
              </label>
              <div className="flex items-center gap-2">
                <Building2 className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
                <select
                  id={isMobile ? 'tenant-filter-mobile' : 'tenant-filter-desktop'}
                  data-testid={isMobile ? 'tenant-filter-mobile' : 'tenant-filter-desktop'}
                  value={isAllTenantsView ? 'all' : activeTenantId}
                  onChange={(e) => {
                    const nextTenant = e.target.value;
                    setActiveTenantId(nextTenant);
                    if (nextTenant !== 'all') {
                      const firstForTenant = services.find((s) => s.tenantId === nextTenant);
                      if (firstForTenant) {
                        setSelectedApiId(firstForTenant.id);
                      }
                    }
                  }}
                  className="w-full bg-transparent text-xs font-semibold text-white focus:outline-none cursor-pointer truncate"
                >
                  <option value="all" className="bg-[#1D1E38] text-white">
                    All Tenants ({tenants.length})
                  </option>
                  {tenants.map((t) => (
                    <option key={t.id} value={t.id} className="bg-[#1D1E38] text-white">
                      {t.name} (/t/{t.slug})
                    </option>
                  ))}
                </select>
              </div>
            </div>
          </>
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
              {scopedServices.map((svc) => {
                const t = tenantMap.get(svc.tenantId);
                return (
                  <option key={svc.id} value={svc.id} className="bg-[#121329] text-white">
                    {svc.name}{t ? ` · /t/${t.slug}` : ''}
                  </option>
                );
              })}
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
            aria-label="Arahint Gateway Home"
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

        {/* Desktop Contextual Inner API Rail (xl+ so tablets/foldables retain generous workspace) */}
        {showApiSubRail && (
          <aside className="hidden xl:block w-56 shrink-0 sticky top-14 h-[calc(100vh-3.5rem)]">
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
          {/* Mobile & Tablet Contextual API Bar (when inner rail collapses below xl) */}
          {showApiSubRail && activeApi && (
            <div className="xl:hidden bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 px-4 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-2">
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

          {/* Persistent Firestore Error Alert Banner */}
          {errorNotice && (
            <div
              role="alert"
              data-testid="workspace-error-banner"
              className="mx-4 sm:mx-8 mt-4 px-4 py-3 text-xs font-medium rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/50 text-red-800 dark:text-red-200 flex items-start justify-between gap-3"
            >
              <span className="inline-flex items-start gap-2">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-600 dark:text-red-400" />
                <span>{errorNotice}</span>
              </span>
              <button
                type="button"
                onClick={() => setErrorNotice(null)}
                aria-label="Dismiss error"
                className="text-red-700 dark:text-red-300 hover:opacity-75 shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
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

          {/* Clean Context Breadcrumb Bar when editing an API */}
          {showApiSubRail && activeApi && (
            <div className="bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 px-4 sm:px-8 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                <button
                  type="button"
                  onClick={() => setPrimarySection('settings')}
                  className="inline-flex items-center gap-1 font-medium text-slate-600 dark:text-slate-400 hover:text-indigo-600 dark:hover:text-indigo-400"
                >
                  <Building2 className="w-3.5 h-3.5 shrink-0" />
                  <span>{tenantMap.get(activeApi.tenantId)?.name || activeApi.tenantId}</span>
                </button>
                <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                <span className="font-mono text-slate-500 dark:text-slate-400">
                  /t/{tenantMap.get(activeApi.tenantId)?.slug || 'tenant'}
                </span>
                <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {activeApi.name}
                </span>
              </div>
              <div className="flex items-center gap-2">
                {scopedServices.length > 1 && (
                  <select
                    aria-label="Switch active API"
                    value={activeApi.id}
                    onChange={(e) => setSelectedApiId(e.target.value)}
                    className="px-2.5 py-1 text-xs rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    {scopedServices.map((svc) => (
                      <option key={svc.id} value={svc.id}>
                        {svc.name}
                      </option>
                    ))}
                  </select>
                )}
                <button
                  type="button"
                  onClick={() => setApiCatalogMode(true)}
                  className="px-2.5 py-1 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  All APIs
                </button>
              </div>
            </div>
          )}

          {/* Main Routed Workspace */}
          <div className="flex-1 p-4 sm:p-6 xl:p-8 max-w-[1320px] w-full mx-auto min-w-0">
            <AnimatePresence mode="wait">
              <motion.div
                className="min-w-0"
                key={`${primarySection}-${apiCatalogMode ? 'catalog' : apiSubSection}-${activeApi?.id || 'none'}`}
                initial={{ opacity: 0, y: 5 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -3 }}
                transition={{ duration: 0.14, ease: [0.16, 1, 0.3, 1] }}
              >
                {workspaceLoading ? (
                  <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-12 text-center space-y-2">
                    <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                      Loading workspace from {storageMode === 'postgres' ? 'PostgreSQL' : 'Firestore'}...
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
                        onOpenTenantApis={(tenantId) => {
                          setActiveTenantId(tenantId);
                          setPrimarySection('apis');
                          setApiCatalogMode(true);
                        }}
                        onAddTenant={handleAddTenant}
                        onNavigate={setPrimarySection}
                      />
                    )}

                    {primarySection === 'apis' && (apiCatalogMode || !activeApi) && (
                      <div className="space-y-4">
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div>
                            <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                              {isAdmin ? 'APIs & OpenAPI Auto-Mapper' : 'Published API Catalog'}
                            </h1>
                            <p className="text-xs text-slate-500 dark:text-slate-400">
                              {activeFilterTenant
                                ? `Filtered to tenant "${activeFilterTenant.name}" (/t/${activeFilterTenant.slug}). All other tenants remain live on the gateway.`
                                : isAdmin
                                  ? 'Showing APIs across all tenants. Upload openapi.json to register routes, or click Configure on any API.'
                                  : 'Inspect registered gateway services across all tenants.'}
                            </p>
                          </div>
                          <div className="flex items-center gap-2">
                            {!isAllTenantsView && (
                              <button
                                type="button"
                                onClick={() => setActiveTenantId('all')}
                                className="px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                              >
                                Show All Tenants
                              </button>
                            )}
                            {activeApi && (
                              <button
                                type="button"
                                onClick={() => setApiCatalogMode(false)}
                                className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                              >
                                Back to {activeApi.name}
                              </button>
                            )}
                          </div>
                        </div>
                        <ServicesOpenApiSection
                          role={role}
                          environment={environment}
                          tenants={tenants}
                          activeTenantId={activeTenantId}
                          services={scopedServices}
                          onRegisterService={(svc) => {
                            void handleRegisterService(svc);
                          }}
                          onRegisterAndOpenCanvas={(svc) => {
                            void handleRegisterService(svc).then((saved) => {
                              if (!saved) return;
                              setSelectedApiId(saved.id);
                              setRecentlyImportedApiId(saved.id);
                              setApiCatalogMode(false);
                              setApiSubSection('design');
                            });
                          }}
                          onToggleServiceStatus={handleToggleServiceStatus}
                          onDeleteService={handleDeleteService}
                          onSelectApiForConfig={(serviceId) => {
                            const targetSvc = services.find((s) => s.id === serviceId);
                            if (targetSvc) {
                              setActiveTenantId(targetSvc.tenantId);
                            }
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
                            gatewayBaseUrl={gatewayBaseUrl}
                            onUpdateGatewayBaseUrl={(nextUrl) => {
                              const cleaned = nextUrl.replace(/\/+$/, '');
                              setGatewayBaseUrl(cleaned);
                              try {
                                window.localStorage.setItem('aegisgate_gateway_public_url', cleaned);
                              } catch {
                                // ignore storage errors
                              }
                            }}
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
                              storageMode={storageMode}
                              firebaseUser={firebaseUser}
                              services={[activeApi]}
                              onUpdateServicePolicy={handleUpdateServicePolicy}
                              onToggleNodeHealth={handleToggleNodeHealth}
                            />
                            <MeshSecuritySection
                              role={role}
                              storageMode={storageMode}
                              firebaseUser={firebaseUser}
                              gatewayBaseUrl={gatewayBaseUrl}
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
                            gatewayBaseUrl={gatewayBaseUrl}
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
                            storageMode={storageMode}
                            firebaseUser={firebaseUser}
                            tenants={tenants}
                            activeTenantId={activeApi.tenantId}
                            services={services}
                            gatewayBaseUrl={gatewayBaseUrl}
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
                            storageMode={storageMode}
                            firebaseUser={firebaseUser}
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
                        storageMode={storageMode}
                        firebaseUser={firebaseUser}
                        gatewayBaseUrl={gatewayBaseUrl}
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
                        storageMode={storageMode}
                        redisConnected={redisConnected}
                        tenants={tenants}
                        services={services}
                        activeTenantId={activeTenantId}
                        auditEvents={auditEvents}
                        messages={broadcastMessages}
                        onSendMessage={handleSendMessage}
                        onUpdateTenantPqc={handleUpdateTenantPqc}
                        onToggleTenantStatus={handleToggleTenantStatus}
                        onDeleteTenant={handleDeleteTenant}
                        onSelectTenant={setActiveTenantId}
                        onOpenTenantApis={(tenantId) => {
                          setActiveTenantId(tenantId);
                          setPrimarySection('apis');
                          setApiCatalogMode(true);
                        }}
                        onOpenTenantDocs={(tenantId) => {
                          setActiveTenantId(tenantId);
                          setPrimarySection('developer_portal');
                        }}
                        onAddTenant={handleAddTenant}
                      />
                    )}

                    {primarySection === 'developer_portal' && (
                      <InteractiveDocsPortal
                        role={role}
                        storageMode={storageMode}
                        firebaseUser={firebaseUser}
                        tenants={tenants}
                        activeTenantId={activeTenantId}
                        services={services}
                        gatewayBaseUrl={gatewayBaseUrl}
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
