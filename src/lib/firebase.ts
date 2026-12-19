import { initializeApp } from 'firebase/app';
import {
  createUserWithEmailAndPassword,
  getAuth,
  GoogleAuthProvider,
  sendEmailVerification,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updateProfile,
  User,
} from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocFromServer,
  getDocs,
  getFirestore,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  writeBatch,
} from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';
import { createDefaultGraviteeApiFields } from '../data/seedData';
import {
  AuditEventRecord,
  AuthProviderType,
  BroadcastMessage,
  GatewayService,
  OAuthClientRecord,
  PqcProfile,
  Tenant,
  UserRole,
} from '../types/gateway';
import { resolveSessionRole } from '../utils/rbac';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export function extractUserFacingFirestoreError(err: unknown, fallback: string): string {
  const raw = err instanceof Error ? err.message : String(err);
  let detail = raw;
  try {
    const parsed = JSON.parse(raw) as Partial<FirestoreErrorInfo>;
    if (parsed && typeof parsed.error === 'string') {
      detail = parsed.error;
    }
  } catch {
    // raw string
  }
  const lower = detail.toLowerCase();
  if (lower.includes('permission-denied') || lower.includes('insufficient permissions')) {
    return `${fallback}: Permission denied by Firestore rules. Ensure you are signed in with the Email/Password Admin account (not Google SSO Read-Only).`;
  }
  if (lower.includes('quota exceeded')) {
    return `${fallback}: Firestore daily quota exceeded. Try again after quota resets (midnight Pacific).`;
  }
  if (lower.includes('client is offline') || lower.includes('unavailable') || lower.includes('network')) {
    return `${fallback}: Network or Firestore connection offline. Check your connection and retry.`;
  }
  return `${fallback}: ${detail.slice(0, 180)}`;
}

let connectionCheckStarted = false;
export function testFirestoreConnection(): void {
  if (connectionCheckStarted) return;
  connectionCheckStarted = true;
  void getDocFromServer(doc(db, 'test', 'connection')).catch((error: unknown) => {
    if (error instanceof Error && error.message.toLowerCase().includes('the client is offline')) {
      console.error('Please check your Firebase configuration (client is offline).');
    }
  });
}
testFirestoreConnection();

export interface BootstrapStatus {
  initialized: boolean;
  initializedAtIso: string | null;
}

export interface AuthenticatedSession {
  role: UserRole;
  provider: AuthProviderType;
  canMutate: boolean;
  displayName: string;
  email: string;
}

function toIsoString(val: unknown): string {
  if (val instanceof Timestamp) {
    return val.toDate().toISOString();
  }
  if (typeof val === 'string' && val.length > 0) {
    return val;
  }
  return new Date().toISOString();
}

export async function checkAdminBootstrapStatus(): Promise<BootstrapStatus> {
  try {
    const snap = await getDoc(doc(db, 'system', 'bootstrap'));
    if (!snap.exists()) {
      return { initialized: false, initializedAtIso: null };
    }
    const data = snap.data();
    return {
      initialized: Boolean(data.initialized),
      initializedAtIso: data.initializedAt ? toIsoString(data.initializedAt) : null,
    };
  } catch (error) {
    console.warn('Bootstrap status check fallback:', error);
    return { initialized: false, initializedAtIso: null };
  }
}

export async function bootstrapInitialAdmin(
  email: string,
  password: string,
  displayName: string
): Promise<User> {
  const trimmedEmail = email.trim();
  const trimmedName = displayName.trim().slice(0, 100);

  // Double-check bootstrap lock before creating Auth account
  const status = await checkAdminBootstrapStatus();
  if (status.initialized) {
    throw new Error('Initial admin account has already been configured. Please sign in instead.');
  }

  const credential = await createUserWithEmailAndPassword(auth, trimmedEmail, password);
  const user = credential.user;

  if (trimmedName) {
    await updateProfile(user, { displayName: trimmedName });
  }

  try {
    const batch = writeBatch(db);
    batch.set(doc(db, 'system', 'bootstrap'), {
      initialized: true,
      initializedAt: serverTimestamp(),
    });
    batch.set(doc(db, 'admins', user.uid), {
      email: trimmedEmail.slice(0, 200),
      grantedAt: serverTimestamp(),
    });
    batch.set(doc(db, 'users', user.uid), {
      uid: user.uid,
      email: trimmedEmail.slice(0, 200),
      displayName: (trimmedName || trimmedEmail.split('@')[0] || 'Platform Admin').slice(0, 100),
      role: 'admin',
      tenantId: 'org_primary',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    await batch.commit();
  } catch (err) {
    // Clean up newly created Auth user if bootstrap lock write was rejected (e.g. race condition)
    try {
      await user.delete();
    } catch {
      await signOut(auth);
    }
    throw err;
  }

  // Send verification email as best-effort without blocking initial login
  try {
    await sendEmailVerification(user);
  } catch {
    // Ignore optional verification mail delivery error
  }

  return user;
}

export async function signInAdminWithEmailPassword(email: string, password: string) {
  return signInWithEmailAndPassword(auth, email.trim(), password);
}

export async function signInReadOnlyWithGoogleSSO() {
  return signInWithPopup(auth, googleProvider);
}

export async function logoutUser() {
  return signOut(auth);
}

export async function resolveAuthenticatedSession(user: User): Promise<AuthenticatedSession> {
  const providerIds = user.providerData.map((p) => p.providerId);
  const isGoogleOnly = providerIds.includes('google.com') && !providerIds.includes('password');

  let isRegisteredAdmin = false;
  if (!isGoogleOnly && providerIds.includes('password')) {
    try {
      const adminSnap = await getDoc(doc(db, 'admins', user.uid));
      isRegisteredAdmin = adminSnap.exists();
    } catch {
      isRegisteredAdmin = false;
    }
  }

  const resolved = resolveSessionRole({
    providerIds,
    isRegisteredAdmin,
  });

  // Upsert viewer profile for Google SSO users (always forced to 'readonly')
  if (resolved.provider === 'google') {
    try {
      const userRef = doc(db, 'users', user.uid);
      const userSnap = await getDoc(userRef);
      if (!userSnap.exists()) {
        await setDoc(userRef, {
          uid: user.uid,
          email: (user.email || 'viewer@google.sso').slice(0, 200),
          displayName: (user.displayName || user.email?.split('@')[0] || 'Google SSO Viewer').slice(
            0,
            100
          ),
          role: 'readonly',
          tenantId: 'readonly_viewer',
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      }
    } catch {
      // Read-only viewer profile write is best-effort and never grants permissions
    }
  }

  return {
    ...resolved,
    displayName: user.displayName || user.email?.split('@')[0] || (resolved.role === 'admin' ? 'Platform Admin' : 'Read-Only Viewer'),
    email: user.email || '',
  };
}

export async function fetchFirestoreWorkspace(user: User): Promise<{
  tenants: Tenant[];
  services: GatewayService[];
  oauthClients: OAuthClientRecord[];
  auditEvents: AuditEventRecord[];
  broadcastMessages: BroadcastMessage[];
}> {
  const tenantsPath = 'tenants';
  const servicesPath = 'services';
  const oauthPath = 'oauthClients';
  const auditPath = 'auditEvents';
  const broadcastPath = 'broadcastMessages';

  let tenants: Tenant[] = [];
  let services: GatewayService[] = [];
  let oauthClients: OAuthClientRecord[] = [];
  let auditEvents: AuditEventRecord[] = [];
  let broadcastMessages: BroadcastMessage[] = [];

  try {
    const tSnap = await getDocs(query(collection(db, tenantsPath), limit(100)));
    tenants = tSnap.docs
      .map((d) => {
        const v = d.data();
        return {
          id: String(v.id || d.id),
          name: String(v.name || 'Tenant'),
          slug: String(v.slug || d.id),
          ownerUid: String(v.ownerUid || user.uid),
          plan: (v.plan as Tenant['plan']) || 'growth',
          status: (v.status as Tenant['status']) || 'active',
          pqcProfile: (v.pqcProfile as Tenant['pqcProfile']) || 'hybrid_x25519_mlkem768',
          rateLimitRpm: Number(v.rateLimitRpm || 600),
          createdAtIso: toIsoString(v.createdAt),
        };
      })
      .sort((a, b) => a.createdAtIso.localeCompare(b.createdAtIso));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, tenantsPath);
  }

  try {
    const sSnap = await getDocs(query(collection(db, servicesPath), limit(100)));
    services = sSnap.docs.map((d) => {
      const v = d.data();
      const slugVal = String(v.slug || d.id);
      const tenantIdVal = String(v.tenantId || '');
      const rpmVal = Number(v.rateLimitRpm || 300);
      const oauthVal = Boolean(v.oauthRequired);
      const parsedRoutes = Array.isArray(v.routes) ? (v.routes as GatewayService['routes']) : [];
      const matchingTenant = tenants.find((t) => t.id === tenantIdVal);
      const tenantSlug = matchingTenant?.slug || tenantIdVal.replace(/^ten_/, '') || 'default';
      return {
        id: String(v.id || d.id),
        tenantId: tenantIdVal,
        ownerUid: String(v.ownerUid || user.uid),
        name: String(v.name || 'Service'),
        slug: slugVal,
        version: String(v.version || '1.0.0'),
        description: String(v.description || ''),
        upstreamBaseUrl: String(v.upstreamBaseUrl || 'https://api.internal.mesh'),
        status: (v.status as GatewayService['status']) || 'active',
        loadBalancerAlgo: (v.loadBalancerAlgo as GatewayService['loadBalancerAlgo']) || 'round_robin',
        rateLimitRpm: rpmVal,
        rateLimitBurst: Number(v.rateLimitBurst || 60),
        converterMode: (v.converterMode as GatewayService['converterMode']) || 'passthrough',
        meshMtlsEnabled: Boolean(v.meshMtlsEnabled),
        oauthRequired: oauthVal,
        pqcCipherSuite: String(v.pqcCipherSuite || 'X25519MLKEM768'),
        canaryWeightPercent: 0,
        ...createDefaultGraviteeApiFields(
          tenantSlug,
          slugVal,
          rpmVal,
          oauthVal,
          parsedRoutes.map((r) => r.upstreamPath)
        ),
        upstreamNodes: [
          {
            id: `${d.id}_node_1`,
            host: String(v.upstreamBaseUrl || 'api.internal.mesh')
              .replace(/^https?:\/\//, '')
              .split('/')[0],
            port: 8443,
            weight: 1,
            activeConnections: 0,
            healthy: true,
            region: 'ap-southeast-1',
            spiffeId: `spiffe://aegisgate.mesh/ns/${tenantSlug}/sa/${slugVal}`,
          },
        ],
        routes: parsedRoutes,
        createdAtIso: toIsoString(v.createdAt),
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, servicesPath);
  }

  try {
    const oSnap = await getDocs(query(collection(db, oauthPath), limit(100)));
    oauthClients = oSnap.docs.map((d) => {
      const v = d.data();
      return {
        id: String(v.id || d.id),
        tenantId: String(v.tenantId || ''),
        ownerUid: String(v.ownerUid || user.uid),
        name: String(v.name || 'OAuth Client'),
        clientIdPublic: String(v.clientIdPublic || ''),
        secretPrefix: String(v.secretPrefix || 'ag_sec_****'),
        grantTypes: Array.isArray(v.grantTypes)
          ? (v.grantTypes as string[])
          : ['client_credentials'],
        scopes: Array.isArray(v.scopes) ? (v.scopes as string[]) : ['api:read'],
        status: (v.status as OAuthClientRecord['status']) || 'active',
        createdAtIso: toIsoString(v.createdAt),
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, oauthPath);
  }

  try {
    const aSnap = await getDocs(
      query(collection(db, auditPath), orderBy('createdAt', 'desc'), limit(100))
    );
    auditEvents = aSnap.docs.map((d) => {
      const v = d.data();
      return {
        id: String(v.id || d.id),
        apiId: typeof v.apiId === 'string' && v.apiId ? v.apiId : undefined,
        apiName: typeof v.apiName === 'string' && v.apiName ? v.apiName : undefined,
        actor: String(v.actor || ''),
        event: String(v.event || 'EVENT'),
        category: (v.category as AuditEventRecord['category']) || 'PROXY',
        environment: (v.environment as AuditEventRecord['environment']) || 'prod',
        timestamp: String(v.timestamp || toIsoString(v.createdAt)),
        detail: String(v.detail || ''),
      };
    });
  } catch {
    auditEvents = [];
  }

  try {
    const bSnap = await getDocs(
      query(collection(db, broadcastPath), orderBy('createdAt', 'desc'), limit(50))
    );
    broadcastMessages = bSnap.docs.map((d) => {
      const v = d.data();
      return {
        id: String(v.id || d.id),
        title: String(v.title || ''),
        channel: (v.channel as BroadcastMessage['channel']) || 'PORTAL_NOTIFICATION',
        audience: String(v.audience || 'All Developers'),
        body: String(v.body || ''),
        sentAt: String(v.sentAt || toIsoString(v.createdAt)),
      };
    });
  } catch {
    broadcastMessages = [];
  }

  return { tenants, services, oauthClients, auditEvents, broadcastMessages };
}

export async function saveTenantToFirestore(tenant: Tenant, user: User) {
  const safeId = tenant.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64);
  const safeSlug = tenant.slug
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64) || 'tenant';
  const safeName = tenant.name.trim().slice(0, 100) || 'Tenant Organization';
  const safeRpm = Number.isFinite(tenant.rateLimitRpm)
    ? Math.max(10, Math.min(1_000_000, Math.round(tenant.rateLimitRpm)))
    : 600;
  const path = `tenants/${safeId}`;
  try {
    await setDoc(doc(db, 'tenants', safeId), {
      id: safeId,
      name: safeName,
      slug: safeSlug,
      ownerUid: user.uid,
      plan: tenant.plan,
      status: tenant.status,
      pqcProfile: tenant.pqcProfile,
      rateLimitRpm: safeRpm,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function updateTenantPqcInFirestore(tenantId: string, pqcProfile: PqcProfile) {
  const path = `tenants/${tenantId}`;
  try {
    await updateDoc(doc(db, 'tenants', tenantId), {
      pqcProfile,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function updateTenantStatusInFirestore(
  tenantId: string,
  status: Tenant['status']
) {
  const path = `tenants/${tenantId}`;
  try {
    await updateDoc(doc(db, 'tenants', tenantId), {
      status,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteTenantInFirestore(tenantId: string) {
  const path = `tenants/${tenantId}`;
  try {
    await deleteDoc(doc(db, 'tenants', tenantId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function saveServiceToFirestore(service: GatewayService, user: User) {
  const path = `services/${service.id}`;
  const boundedRoutes = service.routes.slice(0, 40).map((r) => ({
    id: r.id,
    method: r.method,
    upstreamPath: r.upstreamPath,
    gatewayPath: r.gatewayPath,
    summary: r.summary.slice(0, 140),
    tag: r.tag.slice(0, 48),
    requiresAuth: r.requiresAuth,
    scopes: r.scopes.slice(0, 8),
    params: r.params.slice(0, 8),
    requestBodyExample: r.requestBodyExample || '',
    responseExample: r.responseExample.slice(0, 2000),
  }));

  try {
    await setDoc(doc(db, 'services', service.id), {
      id: service.id.slice(0, 64),
      tenantId: service.tenantId.slice(0, 64),
      ownerUid: user.uid,
      name: service.name.slice(0, 120),
      slug: service.slug.slice(0, 64),
      version: service.version.slice(0, 32),
      description: service.description.slice(0, 600),
      upstreamBaseUrl: service.upstreamBaseUrl.slice(0, 300),
      status: service.status,
      loadBalancerAlgo: service.loadBalancerAlgo,
      rateLimitRpm: Math.max(1, Math.min(1_000_000, service.rateLimitRpm)),
      rateLimitBurst: Math.max(1, Math.min(100_000, service.rateLimitBurst)),
      converterMode: service.converterMode,
      meshMtlsEnabled: service.meshMtlsEnabled,
      oauthRequired: service.oauthRequired,
      pqcCipherSuite: service.pqcCipherSuite.slice(0, 64),
      routeCount: boundedRoutes.length,
      routes: boundedRoutes,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function updateServicePolicyInFirestore(
  serviceId: string,
  patch: Partial<
    Pick<
      GatewayService,
      | 'name'
      | 'version'
      | 'description'
      | 'status'
      | 'loadBalancerAlgo'
      | 'rateLimitRpm'
      | 'rateLimitBurst'
      | 'converterMode'
      | 'meshMtlsEnabled'
      | 'oauthRequired'
      | 'pqcCipherSuite'
    >
  >
) {
  const path = `services/${serviceId}`;
  try {
    await updateDoc(doc(db, 'services', serviceId), {
      ...patch,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteServiceInFirestore(serviceId: string) {
  const path = `services/${serviceId}`;
  try {
    await deleteDoc(doc(db, 'services', serviceId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function saveOAuthClientToFirestore(client: OAuthClientRecord, user: User) {
  const path = `oauthClients/${client.id}`;
  try {
    await setDoc(doc(db, 'oauthClients', client.id), {
      id: client.id.slice(0, 64),
      tenantId: client.tenantId.slice(0, 64),
      ownerUid: user.uid,
      name: client.name.slice(0, 100),
      clientIdPublic: client.clientIdPublic.slice(0, 80),
      secretPrefix: client.secretPrefix.slice(0, 24),
      grantTypes: client.grantTypes.slice(0, 4),
      scopes: client.scopes.slice(0, 12),
      status: client.status,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function revokeOAuthClientInFirestore(clientId: string) {
  const path = `oauthClients/${clientId}`;
  try {
    await updateDoc(doc(db, 'oauthClients', clientId), {
      status: 'revoked',
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function saveAuditEventToFirestore(event: AuditEventRecord) {
  const path = `auditEvents/${event.id}`;
  try {
    await setDoc(doc(db, 'auditEvents', event.id), {
      id: event.id.slice(0, 64),
      apiId: (event.apiId || '').slice(0, 64),
      apiName: (event.apiName || '').slice(0, 120),
      actor: event.actor.slice(0, 200),
      event: event.event.slice(0, 80),
      category: event.category,
      environment: event.environment,
      timestamp: event.timestamp.slice(0, 40),
      detail: event.detail.slice(0, 500),
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function saveBroadcastMessageToFirestore(msg: BroadcastMessage) {
  const path = `broadcastMessages/${msg.id}`;
  try {
    await setDoc(doc(db, 'broadcastMessages', msg.id), {
      id: msg.id.slice(0, 64),
      title: msg.title.slice(0, 160),
      channel: msg.channel,
      audience: msg.audience.slice(0, 120),
      body: msg.body.slice(0, 2000),
      sentAt: msg.sentAt.slice(0, 40),
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}
