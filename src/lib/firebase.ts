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
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';
import { createDefaultGraviteeApiFields } from '../data/seedData';
import { GatewayService, OAuthClientRecord, Tenant } from '../types/gateway';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();

export const BOOTSTRAPPED_ADMIN_EMAIL = 'refito.backup002@gmail.com';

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
    tenantId?: string | null;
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
      tenantId: auth.currentUser?.tenantId,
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

async function testConnection() {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}
void testConnection();

export async function signInWithGoogleSSO() {
  return signInWithPopup(auth, googleProvider);
}

export async function signInWithEmailPassword(email: string, password: string) {
  return signInWithEmailAndPassword(auth, email.trim(), password);
}

export async function registerWithEmailPassword(
  email: string,
  password: string,
  displayName: string
) {
  const credential = await createUserWithEmailAndPassword(auth, email.trim(), password);
  if (displayName.trim()) {
    await updateProfile(credential.user, { displayName: displayName.trim().slice(0, 100) });
  }
  await sendEmailVerification(credential.user);
  return credential;
}

export async function logoutUser() {
  return signOut(auth);
}

export function isVerifiedAdminUser(user: User | null): boolean {
  if (!user) return false;
  return Boolean(user.emailVerified && user.email === BOOTSTRAPPED_ADMIN_EMAIL);
}

export async function ensureUserProfileAndTenant(user: User): Promise<{
  role: 'admin' | 'tenant';
  tenantId: string;
}> {
  const isAdmin = isVerifiedAdminUser(user);
  const role: 'admin' | 'tenant' = isAdmin ? 'admin' : 'tenant';
  const defaultTenantId = `ten_${user.uid.slice(0, 16).replace(/[^a-zA-Z0-9_-]/g, '')}`;

  if (!user.emailVerified) {
    return { role, tenantId: defaultTenantId };
  }

  const userDocRef = doc(db, 'users', user.uid);
  try {
    const snap = await getDoc(userDocRef);
    if (!snap.exists()) {
      await setDoc(userDocRef, {
        uid: user.uid,
        email: (user.email || 'user@aegisgate.local').slice(0, 200),
        displayName: (user.displayName || user.email?.split('@')[0] || 'Gateway User').slice(0, 100),
        role,
        tenantId: defaultTenantId,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      const data = snap.data();
      return {
        role: isAdmin ? 'admin' : data.role === 'admin' ? 'admin' : 'tenant',
        tenantId: typeof data.tenantId === 'string' ? data.tenantId : defaultTenantId,
      };
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, `users/${user.uid}`);
  }

  return { role, tenantId: defaultTenantId };
}

export async function fetchFirestoreWorkspace(user: User, isAdmin: boolean) {
  const tenantsPath = 'tenants';
  const servicesPath = 'services';
  const oauthPath = 'oauthClients';

  let tenants: Tenant[] = [];
  let services: GatewayService[] = [];
  let oauthClients: OAuthClientRecord[] = [];

  try {
    const tq = isAdmin
      ? query(collection(db, tenantsPath), limit(50))
      : query(collection(db, tenantsPath), where('ownerUid', '==', user.uid), limit(50));
    const tSnap = await getDocs(tq);
    tenants = tSnap.docs.map((d) => {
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
        createdAtIso: new Date().toISOString(),
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, tenantsPath);
  }

  try {
    const sq = isAdmin
      ? query(collection(db, servicesPath), limit(50))
      : query(collection(db, servicesPath), where('ownerUid', '==', user.uid), limit(50));
    const sSnap = await getDocs(sq);
    services = sSnap.docs.map((d) => {
      const v = d.data();
      const slugVal = String(v.slug || d.id);
      const tenantIdVal = String(v.tenantId || '');
      const rpmVal = Number(v.rateLimitRpm || 300);
      const oauthVal = Boolean(v.oauthRequired);
      const parsedRoutes = Array.isArray(v.routes) ? (v.routes as GatewayService['routes']) : [];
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
        canaryWeightPercent: 10,
        ...createDefaultGraviteeApiFields(
          tenantIdVal.replace(/^ten_/, ''),
          slugVal,
          rpmVal,
          oauthVal,
          parsedRoutes.map((r) => r.upstreamPath)
        ),
        upstreamNodes: [
          {
            id: `${d.id}_node_1`,
            host: String(v.upstreamBaseUrl || 'api.internal.mesh').replace(/^https?:\/\//, '').split('/')[0],
            port: 8443,
            weight: 3,
            activeConnections: 18,
            healthy: true,
            region: 'ap-southeast-1',
            spiffeId: `spiffe://aegisgate.mesh/ns/${tenantIdVal}/sa/${slugVal}`,
          },
        ],
        routes: parsedRoutes,
        createdAtIso: new Date().toISOString(),
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, servicesPath);
  }

  try {
    const oq = isAdmin
      ? query(collection(db, oauthPath), limit(50))
      : query(collection(db, oauthPath), where('ownerUid', '==', user.uid), limit(50));
    const oSnap = await getDocs(oq);
    oauthClients = oSnap.docs.map((d) => {
      const v = d.data();
      return {
        id: String(v.id || d.id),
        tenantId: String(v.tenantId || ''),
        ownerUid: String(v.ownerUid || user.uid),
        name: String(v.name || 'OAuth Client'),
        clientIdPublic: String(v.clientIdPublic || ''),
        secretPrefix: String(v.secretPrefix || 'ag_sec_****'),
        grantTypes: Array.isArray(v.grantTypes) ? (v.grantTypes as string[]) : ['client_credentials'],
        scopes: Array.isArray(v.scopes) ? (v.scopes as string[]) : ['api:read'],
        status: (v.status as OAuthClientRecord['status']) || 'active',
        createdAtIso: new Date().toISOString(),
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, oauthPath);
  }

  return { tenants, services, oauthClients };
}

export async function saveTenantToFirestore(tenant: Tenant, user: User) {
  const path = `tenants/${tenant.id}`;
  try {
    await setDoc(doc(db, 'tenants', tenant.id), {
      id: tenant.id.slice(0, 64),
      name: tenant.name.slice(0, 100),
      slug: tenant.slug.slice(0, 64),
      ownerUid: user.uid,
      plan: tenant.plan,
      status: tenant.status,
      pqcProfile: tenant.pqcProfile,
      rateLimitRpm: Math.max(10, Math.min(1_000_000, tenant.rateLimitRpm)),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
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
