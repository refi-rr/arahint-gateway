// server.ts
import "dotenv/config";
import express from "express";
import crypto2 from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { getApp, getApps, initializeApp } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import Redis from "ioredis";
import { Pool } from "pg";

// src/utils/controlPlanePayload.ts
var UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
var SLUG_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
var VALID_PLANS = /* @__PURE__ */ new Set(["starter", "growth", "enterprise"]);
var VALID_STATUSES = /* @__PURE__ */ new Set(["active", "suspended"]);
var VALID_PQC = /* @__PURE__ */ new Set([
  "hybrid_x25519_mlkem768",
  "strict_mlkem1024",
  "classical_fallback"
]);
var VALID_LB = /* @__PURE__ */ new Set([
  "round_robin",
  "least_conn",
  "weighted",
  "ketama_hash"
]);
var VALID_CONVERTER = /* @__PURE__ */ new Set([
  "passthrough",
  "json_to_xml",
  "xml_to_json",
  "grpc_transcode",
  "envelope_wrap"
]);
var VALID_RL_KEY = /* @__PURE__ */ new Set([
  "jwt_sub_tenant",
  "api_key",
  "tenant_service",
  "client_ip"
]);
var VALID_REDIS_FAIL = /* @__PURE__ */ new Set(["fail_open", "fail_closed"]);
var VALID_OAS_MODE = /* @__PURE__ */ new Set(["off", "shadow", "enforce"]);
var VALID_ATTEST_MODE = /* @__PURE__ */ new Set(["off", "shadow", "enforce"]);
var UI_CONFIG_ALLOWED_KEYS = /* @__PURE__ */ new Set([
  "plans",
  "virtualHostMode",
  "virtualHosts",
  "entrypoints",
  "subscriptionEntrypoints",
  "deadLetter",
  "responseTemplates",
  "members",
  "pathMappings",
  "alerts",
  "flowExecutionMode",
  "apiResources",
  "apiProperties",
  "visibility",
  "lifecycleState",
  "shardingTags",
  "policyFlow",
  "canaryWeightPercent"
]);
function isValidUuid(value) {
  return typeof value === "string" && UUID_PATTERN.test(value.trim());
}
function normalizeSlug(raw, fallback = "item") {
  const cleaned = raw.toLowerCase().trim().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 64);
  if (!cleaned || !SLUG_PATTERN.test(cleaned)) {
    return fallback;
  }
  return cleaned;
}
function normalizePqcProfile(raw) {
  const val = typeof raw === "string" ? raw.trim() : "";
  if (val === "hybrid_mlkem768") return "hybrid_x25519_mlkem768";
  if (VALID_PQC.has(val)) return val;
  return "hybrid_x25519_mlkem768";
}
function pqcCipherLabelForProfile(profile) {
  if (profile === "strict_mlkem1024") {
    return "TLSv1.3 / ML-KEM-1024 + ML-DSA-87";
  }
  if (profile === "classical_fallback") {
    return "TLSv1.3 / X25519";
  }
  return "TLSv1.3 / X25519MLKEM768 + ML-DSA-65";
}
function deriveUpstreamPoolEntry(upstreamBaseUrl) {
  const raw = upstreamBaseUrl.trim();
  if (!raw) return null;
  try {
    const withScheme = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`;
    const parsed = new URL(withScheme);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    const hostname = parsed.hostname.trim();
    if (!hostname) return null;
    const defaultPort = parsed.protocol === "https:" ? "443" : "80";
    const port = parsed.port || defaultPort;
    const hostFormatted = hostname.includes(":") && !hostname.startsWith("[") ? `[${hostname}]` : hostname;
    return `${hostFormatted}:${port}`;
  } catch {
    return null;
  }
}
function normalizeContextPath(tenantSlug, serviceSlug, custom) {
  if (custom && custom.trim().startsWith("/")) {
    const clean = custom.trim().replace(/\/+/g, "/").replace(/\/+$/, "");
    if (clean.length > 0 && clean.length <= 160 && /^\/[a-zA-Z0-9/_-]+$/.test(clean)) {
      return clean;
    }
  }
  return `/t/${normalizeSlug(tenantSlug, "tenant")}/${normalizeSlug(serviceSlug, "service")}`;
}
function validateTenantInput(body) {
  const name = typeof body.name === "string" ? body.name.trim().slice(0, 100) : "";
  if (name.length < 1) {
    return { ok: false, error: "Tenant organization name is required." };
  }
  const slugSource = typeof body.slug === "string" && body.slug.trim() ? body.slug : name;
  const slug = normalizeSlug(slugSource, "tenant");
  const rawPlan = typeof body.plan === "string" ? body.plan.trim() : "growth";
  const plan = VALID_PLANS.has(rawPlan) ? rawPlan : "growth";
  const rawStatus = typeof body.status === "string" ? body.status.trim() : "active";
  const status = VALID_STATUSES.has(rawStatus) ? rawStatus : "active";
  const pqcProfile = normalizePqcProfile(body.pqcProfile);
  const rawRpm = Number(body.rateLimitRpm);
  const rateLimitRpm = Number.isFinite(rawRpm) ? Math.max(10, Math.min(1e6, Math.round(rawRpm))) : 600;
  return {
    ok: true,
    data: { name, slug, plan, status, pqcProfile, rateLimitRpm }
  };
}
function clampInt(val, fallback, min, max) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}
function sanitizeStringList(val, maxItems, maxLen) {
  if (!Array.isArray(val)) return [];
  return val.filter((item) => typeof item === "string").map((s) => s.trim()).filter((s) => s.length > 0 && s.length <= maxLen).slice(0, maxItems);
}
function sanitizeProductionPolicy(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return void 0;
  }
  const obj = raw;
  const rlKey = typeof obj.rateLimitKeyStrategy === "string" ? obj.rateLimitKeyStrategy.trim() : "";
  const redisFail = typeof obj.redisFailMode === "string" ? obj.redisFailMode.trim() : "";
  const oasMode = typeof obj.oasValidationMode === "string" ? obj.oasValidationMode.trim() : "";
  const attestMode = typeof obj.mobileAttestationMode === "string" ? obj.mobileAttestationMode.trim() : "";
  return {
    killSwitchEnabled: Boolean(obj.killSwitchEnabled),
    killSwitchRetryAfterSec: clampInt(obj.killSwitchRetryAfterSec, 120, 5, 86400),
    rateLimitKeyStrategy: VALID_RL_KEY.has(rlKey) ? rlKey : "jwt_sub_tenant",
    redisFailMode: VALID_REDIS_FAIL.has(redisFail) ? redisFail : "fail_open",
    maxBodyBytes: clampInt(obj.maxBodyBytes, 2097152, 1024, 52428800),
    maxJsonDepth: clampInt(obj.maxJsonDepth, 16, 2, 64),
    ipAllowlistCidrs: sanitizeStringList(obj.ipAllowlistCidrs, 64, 64),
    ipDenylistCidrs: sanitizeStringList(obj.ipDenylistCidrs, 64, 64),
    oasValidationMode: VALID_OAS_MODE.has(oasMode) ? oasMode : "shadow",
    hmacSnapEnabled: Boolean(obj.hmacSnapEnabled),
    hmacTimestampWindowSec: clampInt(obj.hmacTimestampWindowSec, 300, 30, 3600),
    idempotencyRequired: Boolean(obj.idempotencyRequired),
    piiScrubbingEnabled: obj.piiScrubbingEnabled === void 0 ? true : Boolean(obj.piiScrubbingEnabled),
    responseCacheTtlSec: clampInt(obj.responseCacheTtlSec, 0, 0, 86400),
    cbFailureThreshold: clampInt(obj.cbFailureThreshold, 5, 1, 100),
    cbOpenSeconds: clampInt(obj.cbOpenSeconds, 30, 5, 3600),
    connectTimeoutMs: clampInt(obj.connectTimeoutMs, 1500, 100, 6e4),
    readTimeoutMs: clampInt(obj.readTimeoutMs, 8e3, 100, 12e4),
    writeTimeoutMs: clampInt(obj.writeTimeoutMs, 5e3, 100, 12e4),
    safeRetryMaxAttempts: clampInt(obj.safeRetryMaxAttempts, 2, 0, 5),
    mobileAttestationMode: VALID_ATTEST_MODE.has(attestMode) ? attestMode : "off",
    androidPackageNames: sanitizeStringList(obj.androidPackageNames, 24, 160),
    androidCertSha256Digests: sanitizeStringList(obj.androidCertSha256Digests, 24, 128),
    androidRequireStrongIntegrity: Boolean(obj.androidRequireStrongIntegrity),
    iosTeamId: typeof obj.iosTeamId === "string" ? obj.iosTeamId.trim().slice(0, 32) : "",
    iosBundleIds: sanitizeStringList(obj.iosBundleIds, 24, 160),
    attestationNonceTtlSec: clampInt(obj.attestationNonceTtlSec, 180, 30, 900)
  };
}
function sanitizeJsonArray(raw, maxItems, maxBytes) {
  if (!Array.isArray(raw)) return void 0;
  const sliced = raw.slice(0, maxItems);
  try {
    const serialized = JSON.stringify(sliced);
    if (serialized.length > maxBytes) return void 0;
    return JSON.parse(serialized);
  } catch {
    return void 0;
  }
}
function sanitizeJsonObject(raw, maxBytes, allowedKeys) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return void 0;
  const src = raw;
  const picked = {};
  for (const [k, v] of Object.entries(src)) {
    if (allowedKeys && !allowedKeys.has(k)) continue;
    if (v !== void 0) {
      picked[k] = v;
    }
  }
  try {
    const serialized = JSON.stringify(picked);
    if (serialized.length > maxBytes) return void 0;
    return JSON.parse(serialized);
  } catch {
    return void 0;
  }
}
function sanitizeServicePatch(body) {
  const patch = {};
  if (typeof body.name === "string" && body.name.trim()) {
    patch.name = body.name.trim().slice(0, 120);
  }
  if (typeof body.version === "string" && body.version.trim()) {
    patch.version = body.version.trim().slice(0, 32);
  }
  if (typeof body.description === "string") {
    patch.description = body.description.trim().slice(0, 600);
  }
  if (typeof body.contextPath === "string" && body.contextPath.trim()) {
    const cleaned = body.contextPath.trim().replace(/\/+/g, "/").replace(/\/+$/, "");
    if (cleaned.startsWith("/") && cleaned.length <= 160 && /^\/[a-zA-Z0-9/_-]+$/.test(cleaned)) {
      patch.contextPath = cleaned;
    }
  }
  if (body.status === "active" || body.status === "paused" || body.status === "deprecated") {
    patch.status = body.status;
  }
  if (typeof body.upstreamBaseUrl === "string" && body.upstreamBaseUrl.trim()) {
    const entry = deriveUpstreamPoolEntry(body.upstreamBaseUrl);
    if (entry) {
      patch.upstreamBaseUrl = body.upstreamBaseUrl.trim().replace(/\/+$/, "").slice(0, 300);
      patch.upstreamPool = [entry];
    }
  }
  if (typeof body.loadBalancerAlgo === "string" && VALID_LB.has(body.loadBalancerAlgo)) {
    patch.loadBalancerAlgo = body.loadBalancerAlgo;
  }
  if (body.rateLimitRpm !== void 0) {
    const n = Number(body.rateLimitRpm);
    if (Number.isFinite(n)) patch.rateLimitRpm = Math.max(1, Math.min(1e6, Math.round(n)));
  }
  if (body.rateLimitBurst !== void 0) {
    const n = Number(body.rateLimitBurst);
    if (Number.isFinite(n)) patch.rateLimitBurst = Math.max(1, Math.min(1e5, Math.round(n)));
  }
  if (typeof body.converterMode === "string" && VALID_CONVERTER.has(body.converterMode)) {
    patch.converterMode = body.converterMode;
  }
  if (typeof body.meshMtlsEnabled === "boolean") {
    patch.meshMtlsEnabled = body.meshMtlsEnabled;
  }
  if (typeof body.oauthRequired === "boolean") {
    patch.oauthRequired = body.oauthRequired;
  }
  if (typeof body.pqcCipherSuite === "string" && body.pqcCipherSuite.trim()) {
    patch.pqcCipherSuite = body.pqcCipherSuite.trim().slice(0, 64);
  }
  if (body.policyFlows !== void 0) {
    const flows = sanitizeJsonArray(body.policyFlows, 30, 262144);
    if (flows) patch.policyFlows = flows;
  }
  if (body.cors !== void 0) {
    const cors = sanitizeJsonObject(body.cors, 16384);
    if (cors) patch.cors = cors;
  }
  if (body.routes !== void 0) {
    const routes = sanitizeJsonArray(body.routes, 120, 262144);
    if (routes) patch.routes = routes;
  }
  if (body.uiConfig !== void 0) {
    const uiConfig = sanitizeJsonObject(body.uiConfig, 262144, UI_CONFIG_ALLOWED_KEYS);
    if (uiConfig) patch.uiConfig = uiConfig;
  }
  if (body.productionPolicy !== void 0) {
    const policy = sanitizeProductionPolicy(body.productionPolicy);
    if (policy) patch.productionPolicy = policy;
  }
  return patch;
}
function resolveServerRole(input) {
  if (input.signInProvider === "google.com") {
    return { role: "readonly", provider: "google", canMutate: false };
  }
  if (input.signInProvider === "password" && input.isRegisteredAdmin) {
    return { role: "admin", provider: "password", canMutate: true };
  }
  return { role: "readonly", provider: "password", canMutate: false };
}
function stripOuterQuotes(raw) {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && (trimmed.startsWith('"') && trimmed.endsWith('"') || trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}
function classifyPgError(err) {
  const e = err || {};
  const code = typeof e.code === "string" ? e.code.trim() : "";
  const msg = typeof e.message === "string" ? e.message.toLowerCase() : "";
  if (code === "ECONNREFUSED" || msg.includes("econnrefused") || msg.includes("connection refused")) {
    return {
      code: "ECONNREFUSED",
      hint: "Connection refused. Inside Docker use host.docker.internal (not localhost/127.0.0.1), and confirm PostgreSQL listen_addresses accepts container traffic."
    };
  }
  if (code === "ENOTFOUND" || code === "EAI_AGAIN" || msg.includes("enotfound") || msg.includes("getaddrinfo")) {
    return {
      code: code || "ENOTFOUND",
      hint: "PostgreSQL hostname could not be resolved from inside the aegisgate-fe container."
    };
  }
  if (code === "ETIMEDOUT" || msg.includes("timeout") || msg.includes("timed out")) {
    return {
      code: "ETIMEDOUT",
      hint: "Connection timed out. Check host firewall (firewalld/ufw) so the Docker bridge subnet can reach PostgreSQL port 5432."
    };
  }
  if (code === "28P01" || msg.includes("password authentication failed")) {
    return {
      code: "28P01",
      hint: "Password authentication failed. Verify credentials in DATABASE_URL and URL-encode special characters (e.g. @ # : / %)."
    };
  }
  if (code === "28000" || msg.includes("pg_hba.conf")) {
    return {
      code: "28000",
      hint: "Rejected by pg_hba.conf. Allow the Docker network subnet in PostgreSQL pg_hba.conf and reload PostgreSQL."
    };
  }
  if (code === "3D000" || msg.includes("database") && msg.includes("does not exist")) {
    return {
      code: "3D000",
      hint: "Target database in DATABASE_URL does not exist."
    };
  }
  if (code === "42501" || msg.includes("permission denied")) {
    return {
      code: "42501",
      hint: "Insufficient PostgreSQL privilege to initialize tables. Run migrations 001-004 as DB owner or grant privileges to the app role."
    };
  }
  if (msg.includes("ssl") || msg.includes("tls") || msg.includes("certificate")) {
    return {
      code: "SSL_ERROR",
      hint: "TLS/SSL handshake failed. Check the sslmode parameter in DATABASE_URL (e.g. sslmode=disable for local private network, or valid CA cert)."
    };
  }
  if (msg.includes("invalid url") || code === "ERR_INVALID_URL") {
    return {
      code: "INVALID_URL",
      hint: "DATABASE_URL format is invalid. URL-encode special characters in the password and avoid extra quotes."
    };
  }
  return {
    code: code || "UNKNOWN",
    hint: 'PostgreSQL could not be reached. Inspect "docker logs aegisgate-fe" on the server for the exact reason.'
  };
}

// src/utils/realRuntimeHelpers.ts
import crypto from "node:crypto";
function hashOAuthSecret(secret, saltHex) {
  const salt = saltHex && /^[a-f0-9]+$/i.test(saltHex) ? saltHex.toLowerCase() : crypto.randomBytes(16).toString("hex");
  const digestHex = crypto.createHash("sha256").update(`${salt}:${secret}`, "utf8").digest("hex");
  return {
    scheme: "sha256_salted_v1",
    saltHex: salt,
    digestHex,
    formatted: `sha256_salted_v1$${salt}$${digestHex}`
  };
}
function verifyOAuthSecret(secret, storedHash) {
  if (!secret || !storedHash) return false;
  const parts = storedHash.split("$");
  if (parts.length !== 3) return false;
  const [scheme, salt, expectedHex] = parts;
  if (scheme !== "sha256_salted_v1" || !salt || !expectedHex) return false;
  const computedHex = crypto.createHash("sha256").update(`${salt}:${secret}`, "utf8").digest("hex");
  const a = Buffer.from(computedHex, "utf8");
  const b = Buffer.from(expectedHex.toLowerCase(), "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
function hashApiKeySha256(rawKey) {
  return crypto.createHash("sha256").update(rawKey, "utf8").digest("hex");
}
function base64UrlEncode(input) {
  return Buffer.from(input).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function signJwtHs256(payload, secretBytes) {
  const headerB64 = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payloadB64 = base64UrlEncode(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.createHmac("sha256", secretBytes).update(signingInput, "utf8").digest();
  return `${signingInput}.${base64UrlEncode(sig)}`;
}
function parsePrometheusMetrics(text) {
  const requests = [];
  let totalRequests = 0;
  let rateLimitedTotal = 0;
  let circuitOpenTotal = 0;
  let droppedLogsTotal = 0;
  const lines = text.split(/\r?\n/);
  const reqRe = /^aegis_requests_total\{tenant="([^"]*)",route_template="([^"]*)",status="(\d+)"\}\s+(\d+(?:\.\d+)?)$/;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const reqMatch = line.match(reqRe);
    if (reqMatch) {
      const count = Math.round(Number(reqMatch[4]));
      if (Number.isFinite(count)) {
        requests.push({
          tenant: reqMatch[1],
          routeTemplate: reqMatch[2],
          status: Number(reqMatch[3]),
          count
        });
        totalRequests += count;
      }
      continue;
    }
    const parts = line.split(/\s+/);
    if (parts.length !== 2) continue;
    const metricVal = Math.round(Number(parts[1]));
    if (!Number.isFinite(metricVal)) continue;
    if (parts[0] === "aegis_rate_limited_total") rateLimitedTotal = metricVal;
    else if (parts[0] === "aegis_circuit_open_total") circuitOpenTotal = metricVal;
    else if (parts[0] === "aegis_access_log_dropped_total") droppedLogsTotal = metricVal;
  }
  return {
    requests,
    totalRequests,
    rateLimitedTotal,
    circuitOpenTotal,
    droppedLogsTotal
  };
}
function buildSafeGatewayTargetUrl(baseUrl, contextPath, relativePath) {
  const baseParsed = new URL(baseUrl);
  if (baseParsed.protocol !== "http:" && baseParsed.protocol !== "https:") {
    throw new Error("Configured gateway base URL must use http or https.");
  }
  const rawRel = (relativePath || "/").trim();
  if (/[\r\n]/.test(rawRel) || /[\r\n]/.test(contextPath)) {
    throw new Error("Invalid control characters in request path.");
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawRel) || rawRel.startsWith("//")) {
    throw new Error("Absolute URLs and scheme overrides are not allowed.");
  }
  if (rawRel.includes("..") || /%2e%2e/i.test(rawRel)) {
    throw new Error("Path traversal sequences are not allowed.");
  }
  const cleanCtx = `/${contextPath.replace(/^\/+|\/+$/g, "")}`;
  const [pathOnly, queryPart] = rawRel.split("?", 2);
  const cleanSub = pathOnly.replace(/^\/+/, "");
  const fullPath = cleanSub ? `${cleanCtx}/${cleanSub}` : cleanCtx;
  const resolved = new URL(fullPath, baseParsed.origin);
  if (resolved.origin !== baseParsed.origin) {
    throw new Error("Resolved target escaped the configured gateway origin.");
  }
  if (queryPart !== void 0 && queryPart.length > 0) {
    resolved.search = queryPart;
  }
  return resolved.toString();
}

// server.ts
function loadFirebaseProjectId() {
  if (process.env.FIREBASE_PROJECT_ID && process.env.FIREBASE_PROJECT_ID.trim()) {
    return process.env.FIREBASE_PROJECT_ID.trim();
  }
  try {
    const cfgPath = path.resolve(process.cwd(), "firebase-applet-config.json");
    const raw = fs.readFileSync(cfgPath, "utf8");
    const parsed = JSON.parse(raw);
    return parsed.projectId || "";
  } catch {
    return "";
  }
}
var firebaseProjectId = loadFirebaseProjectId();
var adminApp = getApps().length ? getApp() : initializeApp(firebaseProjectId ? { projectId: firebaseProjectId } : void 0);
var adminAuth = getAuth(adminApp);
var databaseUrl = stripOuterQuotes(process.env.DATABASE_URL || "");
var redisUrl = stripOuterQuotes(process.env.REDIS_URL || "");
var rawEnv = stripOuterQuotes(process.env.AEGIS_ENV || "prod").toLowerCase();
var defaultEnv = rawEnv === "staging" || rawEnv === "dev" ? rawEnv : "prod";
var rawGatewayPublicUrl = stripOuterQuotes(
  process.env.GATEWAY_PUBLIC_URL || "https://api-gateway.arahint.id"
).replace(/\/+$/, "");
var gatewayPublicUrl = /^https?:\/\//i.test(rawGatewayPublicUrl) ? rawGatewayPublicUrl : "https://api-gateway.arahint.id";
var rawGatewayDataPlaneUrl = stripOuterQuotes(
  process.env.GATEWAY_DATA_PLANE_URL || gatewayPublicUrl
).replace(/\/+$/, "");
var gatewayDataPlaneUrl = /^https?:\/\//i.test(rawGatewayDataPlaneUrl) ? rawGatewayDataPlaneUrl : gatewayPublicUrl;
var rawGatewayAdminUrl = stripOuterQuotes(
  process.env.GATEWAY_ADMIN_URL || "http://aegisgate-gateway:9090"
).replace(/\/+$/, "");
var gatewayAdminUrl = /^https?:\/\//i.test(rawGatewayAdminUrl) ? rawGatewayAdminUrl : "http://aegisgate-gateway:9090";
var gatewayAdminCandidates = Array.from(
  new Set(
    [
      gatewayAdminUrl,
      /host\.docker\.internal/i.test(gatewayAdminUrl) ? "http://aegisgate-gateway:9090" : ""
    ].filter(Boolean)
  )
);
async function fetchGatewayAdmin(pathname, timeoutMs = 2e3) {
  const tryOne = async (base) => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const resp = await fetch(`${base}${pathname}`, { signal: ctrl.signal });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      return resp;
    } finally {
      clearTimeout(timer);
    }
  };
  if (gatewayAdminCandidates.length === 1) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      return await fetch(`${gatewayAdminCandidates[0]}${pathname}`, { signal: ctrl.signal });
    } finally {
      clearTimeout(timer);
    }
  }
  return Promise.any(gatewayAdminCandidates.map((base) => tryOne(base)));
}
var configuredJwtSecret = stripOuterQuotes(process.env.AEGIS_JWT_HS256_SECRET || "");
var oauthJwtSecretConfigured = configuredJwtSecret.length >= 16;
var oauthJwtSecretBytes = oauthJwtSecretConfigured ? Buffer.from(configuredJwtSecret, "utf8") : crypto2.randomBytes(32);
if (!oauthJwtSecretConfigured) {
  console.warn(
    "[aegisgate-cp] AEGIS_JWT_HS256_SECRET not configured (or <16 chars). Using ephemeral in-memory key; tokens signed here will NOT match Rust Pingora until both share the same secret."
  );
}
var rawOauthIssuer = stripOuterQuotes(process.env.AEGIS_JWT_ISSUER || gatewayPublicUrl).replace(
  /\/+$/,
  ""
);
var oauthJwtIssuer = /^https?:\/\//i.test(rawOauthIssuer) ? rawOauthIssuer : gatewayPublicUrl;
var oauthJwtAudience = stripOuterQuotes(process.env.AEGIS_JWT_AUDIENCE || "");
var hasPostgresConfig = databaseUrl.length > 0 && /^postgres(ql)?:\/\//i.test(databaseUrl);
var pgPool = null;
var pgReady = false;
var pgSchemaReady = false;
var schemaInitPromise = null;
var lastPgError = null;
var redisClient = null;
var redisReady = false;
var BOOTSTRAP_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS tenants (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    tier            TEXT NOT NULL DEFAULT 'enterprise',
    pqc_profile     TEXT NOT NULL DEFAULT 'hybrid_x25519_mlkem768',
    rate_limit_rpm  INTEGER NOT NULL DEFAULT 1200,
    status          TEXT NOT NULL DEFAULT 'active',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS api_services (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    slug                TEXT NOT NULL,
    name                TEXT NOT NULL,
    version             TEXT NOT NULL DEFAULT '1.0.0',
    environment         TEXT NOT NULL DEFAULT 'prod',
    context_path        TEXT NOT NULL,
    upstream_base_url   TEXT NOT NULL,
    load_balancer_algo  TEXT NOT NULL DEFAULT 'least_conn',
    rate_limit_rpm      INTEGER NOT NULL DEFAULT 600,
    converter_mode      TEXT NOT NULL DEFAULT 'passthrough',
    oauth_required      BOOLEAN NOT NULL DEFAULT TRUE,
    mesh_mtls_spiffe    TEXT,
    policy_flows_json   JSONB NOT NULL DEFAULT '[]'::jsonb,
    upstream_pool_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    cors_json           JSONB NOT NULL DEFAULT '{}'::jsonb,
    status              TEXT NOT NULL DEFAULT 'active',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, slug, environment)
);

ALTER TABLE api_services
    ADD COLUMN IF NOT EXISTS description      TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS rate_limit_burst INTEGER NOT NULL DEFAULT 60,
    ADD COLUMN IF NOT EXISTS pqc_cipher_suite TEXT NOT NULL DEFAULT 'TLSv1.3 / X25519MLKEM768 + ML-DSA-65',
    ADD COLUMN IF NOT EXISTS routes_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS owner_uid        TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS ui_config_json   JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS gateway_security_policies (
    service_id                  UUID PRIMARY KEY REFERENCES api_services(id) ON DELETE CASCADE,
    kill_switch_enabled         BOOLEAN NOT NULL DEFAULT FALSE,
    kill_switch_retry_after_sec INTEGER NOT NULL DEFAULT 120,
    rate_limit_key_strategy     TEXT NOT NULL DEFAULT 'jwt_sub_tenant',
    redis_fail_mode             TEXT NOT NULL DEFAULT 'fail_open',
    max_body_bytes              BIGINT NOT NULL DEFAULT 2097152,
    max_json_depth              INTEGER NOT NULL DEFAULT 16,
    ip_allowlist_cidrs          TEXT[] NOT NULL DEFAULT '{}',
    ip_denylist_cidrs           TEXT[] NOT NULL DEFAULT '{}',
    oas_validation_mode         TEXT NOT NULL DEFAULT 'shadow',
    hmac_snap_enabled           BOOLEAN NOT NULL DEFAULT FALSE,
    hmac_timestamp_window_sec   INTEGER NOT NULL DEFAULT 300,
    idempotency_required        BOOLEAN NOT NULL DEFAULT FALSE,
    pii_scrubbing_enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    response_cache_ttl_sec      INTEGER NOT NULL DEFAULT 0,
    cb_failure_threshold        INTEGER NOT NULL DEFAULT 5,
    cb_open_seconds             INTEGER NOT NULL DEFAULT 30,
    connect_timeout_ms          INTEGER NOT NULL DEFAULT 1500,
    read_timeout_ms             INTEGER NOT NULL DEFAULT 8000,
    write_timeout_ms            INTEGER NOT NULL DEFAULT 5000,
    safe_retry_max_attempts     INTEGER NOT NULL DEFAULT 2,
    mobile_attestation_mode     TEXT NOT NULL DEFAULT 'off',
    android_package_names       TEXT[] NOT NULL DEFAULT '{}',
    android_cert_sha256_digests TEXT[] NOT NULL DEFAULT '{}',
    android_require_strong_integrity BOOLEAN NOT NULL DEFAULT FALSE,
    ios_team_id                 TEXT NOT NULL DEFAULT '',
    ios_bundle_ids              TEXT[] NOT NULL DEFAULT '{}',
    attestation_nonce_ttl_sec   INTEGER NOT NULL DEFAULT 180,
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS gateway_audit_events (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       UUID REFERENCES tenants(id) ON DELETE SET NULL,
    service_id      UUID REFERENCES api_services(id) ON DELETE SET NULL,
    actor           TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    category        TEXT NOT NULL,
    detail          TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS control_plane_admins (
    uid          TEXT PRIMARY KEY,
    email        TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    granted_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS control_plane_oauth_clients (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    owner_uid        TEXT NOT NULL DEFAULT '',
    name             TEXT NOT NULL,
    client_id_public TEXT NOT NULL UNIQUE,
    secret_prefix    TEXT NOT NULL,
    secret_hash      TEXT NOT NULL DEFAULT '',
    grant_types      TEXT[] NOT NULL DEFAULT ARRAY['client_credentials'],
    scopes           TEXT[] NOT NULL DEFAULT ARRAY['api:read'],
    status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE control_plane_oauth_clients
    ADD COLUMN IF NOT EXISTS secret_hash TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS api_plans (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    service_id      UUID NOT NULL REFERENCES api_services(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    security_type   TEXT NOT NULL CHECK (security_type IN ('KEY_LESS', 'API_KEY', 'OAUTH2', 'JWT')),
    rate_limit_rpm  INTEGER NOT NULL DEFAULT 300,
    quota_per_day   INTEGER NOT NULL DEFAULT 50000,
    validation_mode TEXT NOT NULL DEFAULT 'AUTO',
    status          TEXT NOT NULL DEFAULT 'PUBLISHED',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS api_subscriptions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    plan_id         UUID NOT NULL REFERENCES api_plans(id) ON DELETE CASCADE,
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    consumer_name   TEXT NOT NULL,
    key_prefix      TEXT NOT NULL,
    api_key_sha256  TEXT NOT NULL UNIQUE,
    scopes          TEXT[] NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'ACTIVE',
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS gateway_access_logs (
    id              BIGSERIAL PRIMARY KEY,
    trace_id        TEXT NOT NULL,
    service_id      UUID REFERENCES api_services(id) ON DELETE SET NULL,
    tenant_slug     TEXT NOT NULL DEFAULT 'unknown',
    route_template  TEXT NOT NULL DEFAULT '/',
    method          TEXT NOT NULL,
    path            TEXT NOT NULL,
    status          INTEGER NOT NULL,
    latency_ms      INTEGER NOT NULL DEFAULT 0,
    upstream        TEXT NOT NULL DEFAULT '',
    entrypoint      TEXT NOT NULL DEFAULT 'HTTP Proxy',
    pqc_cipher      TEXT NOT NULL DEFAULT 'X25519MLKEM768',
    detail_scrubbed TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE gateway_access_logs ADD COLUMN IF NOT EXISTS upstream TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_access_logs_created_at
    ON gateway_access_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_access_logs_service_created
    ON gateway_access_logs (service_id, created_at DESC);

CREATE TABLE IF NOT EXISTS control_plane_broadcast_messages (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title      TEXT NOT NULL,
    channel    TEXT NOT NULL CHECK (channel IN ('PORTAL_NOTIFICATION', 'WEBHOOK', 'EMAIL')),
    audience   TEXT NOT NULL,
    body       TEXT NOT NULL,
    sent_at    TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
`;
async function ensureSchemaReady() {
  if (!pgPool) return false;
  if (pgSchemaReady) return true;
  if (schemaInitPromise) {
    await schemaInitPromise;
    return pgSchemaReady;
  }
  schemaInitPromise = (async () => {
    try {
      const existing = await pgPool.query(
        `SELECT (
           to_regclass('public.tenants') IS NULL OR
           to_regclass('public.api_services') IS NULL OR
           to_regclass('public.gateway_security_policies') IS NULL OR
           to_regclass('public.gateway_audit_events') IS NULL OR
           to_regclass('public.control_plane_admins') IS NULL OR
           to_regclass('public.control_plane_oauth_clients') IS NULL OR
           to_regclass('public.api_plans') IS NULL OR
           to_regclass('public.api_subscriptions') IS NULL OR
           to_regclass('public.gateway_access_logs') IS NULL OR
           to_regclass('public.control_plane_broadcast_messages') IS NULL
         ) AS missing`
      );
      const colCheck = await pgPool.query(
        `SELECT COUNT(*)::text AS cnt
         FROM information_schema.columns
         WHERE table_schema = 'public'
           AND (
             (table_name = 'api_services' AND column_name IN ('description', 'rate_limit_burst', 'pqc_cipher_suite', 'routes_json', 'owner_uid', 'ui_config_json'))
             OR (table_name = 'control_plane_oauth_clients' AND column_name = 'secret_hash')
             OR (table_name = 'gateway_access_logs' AND column_name = 'upstream')
           )`
      );
      if (!existing.rows[0]?.missing && Number(colCheck.rows[0]?.cnt || "0") === 8) {
        pgSchemaReady = true;
        lastPgError = null;
        console.log("[aegisgate-cp] PostgreSQL schema already present (Single Source of Truth active)");
        return;
      }
      await pgPool.query("CREATE EXTENSION IF NOT EXISTS pgcrypto").catch(() => void 0);
      await pgPool.query(BOOTSTRAP_SCHEMA_SQL);
      pgSchemaReady = true;
      lastPgError = null;
      console.log("[aegisgate-cp] PostgreSQL schema verified (Single Source of Truth active)");
    } catch (err) {
      const diag = classifyPgError(err);
      lastPgError = diag;
      pgSchemaReady = false;
      console.error(
        `[aegisgate-cp] PostgreSQL schema bootstrap error [${diag.code}]: ${diag.hint}`
      );
    } finally {
      schemaInitPromise = null;
    }
  })();
  await schemaInitPromise;
  return pgSchemaReady;
}
async function probePostgres() {
  if (!pgPool) {
    pgReady = false;
    return false;
  }
  try {
    await pgPool.query("SELECT 1");
    pgReady = true;
    if (!pgSchemaReady) {
      await ensureSchemaReady();
    } else {
      lastPgError = null;
    }
    return pgSchemaReady;
  } catch (err) {
    pgReady = false;
    const diag = classifyPgError(err);
    lastPgError = diag;
    console.error(`[aegisgate-cp] PostgreSQL probe failed [${diag.code}]: ${diag.hint}`);
    return false;
  }
}
async function initDatastores() {
  if (hasPostgresConfig) {
    const rawMax = Number(process.env.PG_MAX_CONNECTIONS || 10);
    const max = Number.isFinite(rawMax) ? Math.max(2, Math.min(50, Math.round(rawMax))) : 10;
    try {
      const parsed = new URL(databaseUrl);
      console.log(
        `[aegisgate-cp] Connecting to PostgreSQL target host=${parsed.hostname} port=${parsed.port || "5432"} db=${parsed.pathname.replace(/^\//, "") || "postgres"}`
      );
    } catch {
      lastPgError = {
        code: "INVALID_URL",
        hint: "DATABASE_URL format is invalid. URL-encode special characters in the password and avoid extra quotes."
      };
      console.error(`[aegisgate-cp] ${lastPgError.hint}`);
    }
    pgPool = new Pool({
      connectionString: databaseUrl,
      max,
      connectionTimeoutMillis: 5e3,
      idleTimeoutMillis: 3e4
    });
    const ok = await probePostgres();
    if (ok) {
      console.log("[aegisgate-cp] Connected to PostgreSQL (Single Source of Truth active)");
    }
  } else {
    if (databaseUrl.length > 0) {
      lastPgError = {
        code: "INVALID_URL",
        hint: "DATABASE_URL must start with postgres:// or postgresql:// (check for stray quotes or prefix)."
      };
      console.error(`[aegisgate-cp] ${lastPgError.hint}`);
    } else {
      console.log("[aegisgate-cp] DATABASE_URL not configured \u2014 running in Firestore fallback mode");
    }
  }
  if (redisUrl && /^rediss?:\/\//i.test(redisUrl)) {
    try {
      redisClient = new Redis(redisUrl, {
        lazyConnect: true,
        maxRetriesPerRequest: 2,
        enableOfflineQueue: false
      });
      redisClient.on("ready", () => {
        redisReady = true;
      });
      redisClient.on("end", () => {
        redisReady = false;
      });
      redisClient.on("error", () => {
        redisReady = false;
      });
      await redisClient.connect();
      redisReady = true;
      console.log("[aegisgate-cp] Connected to Redis");
    } catch (err) {
      redisReady = false;
      console.warn(
        "[aegisgate-cp] Redis connection skipped:",
        err instanceof Error ? err.message : "unavailable"
      );
    }
  }
}
async function notifyGatewayConfigChanged(reason) {
  if (!redisClient || !redisReady) return;
  try {
    await redisClient.incr("aegis:config:version");
    await redisClient.publish("aegis:config:reload", JSON.stringify({ reason, at: Date.now() }));
  } catch {
  }
}
async function appendPgAudit(params) {
  if (!pgPool || !pgReady) return;
  try {
    await pgPool.query(
      `INSERT INTO gateway_audit_events (tenant_id, service_id, actor, event_type, category, detail)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        params.tenantId && isValidUuid(params.tenantId) ? params.tenantId : null,
        params.serviceId && isValidUuid(params.serviceId) ? params.serviceId : null,
        params.actor.slice(0, 200),
        params.eventType.slice(0, 80),
        params.category.slice(0, 32),
        params.detail.slice(0, 500)
      ]
    );
  } catch {
  }
}
async function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) {
    res.status(401).json({ error: "Missing Authorization Bearer token." });
    return;
  }
  const token = header.slice("Bearer ".length).trim();
  if (!token) {
    res.status(401).json({ error: "Empty bearer token." });
    return;
  }
  let decoded;
  try {
    decoded = await adminAuth.verifyIdToken(token);
  } catch {
    res.status(401).json({ error: "Invalid or expired authentication token." });
    return;
  }
  const signInProvider = decoded.firebase?.sign_in_provider || "";
  let isRegisteredAdmin = false;
  if (pgPool && pgReady && signInProvider === "password") {
    const client = await pgPool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT pg_advisory_xact_lock(81301)");
      const countRes = await client.query("SELECT COUNT(*)::text AS cnt FROM control_plane_admins");
      const count = Number(countRes.rows[0]?.cnt || "0");
      if (count === 0) {
        await client.query(
          `INSERT INTO control_plane_admins (uid, email, display_name)
           VALUES ($1, $2, $3)
           ON CONFLICT (uid) DO NOTHING`,
          [
            decoded.uid,
            (decoded.email || "admin@local").slice(0, 200),
            (typeof decoded.name === "string" ? decoded.name : "").slice(0, 100)
          ]
        );
        isRegisteredAdmin = true;
      } else {
        const existsRes = await client.query("SELECT 1 FROM control_plane_admins WHERE uid = $1 LIMIT 1", [
          decoded.uid
        ]);
        isRegisteredAdmin = existsRes.rowCount !== null && existsRes.rowCount > 0;
      }
      await client.query("COMMIT");
    } catch {
      await client.query("ROLLBACK").catch(() => void 0);
      isRegisteredAdmin = false;
    } finally {
      client.release();
    }
  }
  const resolved = resolveServerRole({
    signInProvider,
    emailVerified: Boolean(decoded.email_verified),
    isRegisteredAdmin
  });
  req.decodedToken = decoded;
  req.userRole = resolved.role;
  req.userProvider = resolved.provider;
  req.canMutate = resolved.canMutate;
  next();
}
function requirePostgres(_req, res, next) {
  if (!pgPool || !pgReady) {
    res.status(503).json({
      error: "PostgreSQL Single Source of Truth is not connected. Check DATABASE_URL in .env."
    });
    return;
  }
  next();
}
function requireAdmin(req, res, next) {
  if (!req.canMutate || req.userRole !== "admin") {
    res.status(403).json({
      error: "Read-only access. Only the Email/Password Administrator can perform changes."
    });
    return;
  }
  next();
}
function mapTenantRow(r) {
  return {
    id: String(r.id),
    name: String(r.name),
    slug: String(r.slug),
    ownerUid: "postgres",
    plan: r.tier || "enterprise",
    status: r.status || "active",
    pqcProfile: normalizePqcProfile(r.pqc_profile),
    rateLimitRpm: Number(r.rate_limit_rpm || 600),
    createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at || (/* @__PURE__ */ new Date()).toISOString())
  };
}
var SERVICE_SELECT_SQL = `
  SELECT s.*, t.slug AS tenant_slug,
         gp.service_id AS gp_service_id,
         gp.kill_switch_enabled AS gp_kill_switch_enabled,
         gp.kill_switch_retry_after_sec AS gp_kill_switch_retry_after_sec,
         gp.rate_limit_key_strategy AS gp_rate_limit_key_strategy,
         gp.redis_fail_mode AS gp_redis_fail_mode,
         gp.max_body_bytes AS gp_max_body_bytes,
         gp.max_json_depth AS gp_max_json_depth,
         gp.ip_allowlist_cidrs AS gp_ip_allowlist_cidrs,
         gp.ip_denylist_cidrs AS gp_ip_denylist_cidrs,
         gp.oas_validation_mode AS gp_oas_validation_mode,
         gp.hmac_snap_enabled AS gp_hmac_snap_enabled,
         gp.hmac_timestamp_window_sec AS gp_hmac_timestamp_window_sec,
         gp.idempotency_required AS gp_idempotency_required,
         gp.pii_scrubbing_enabled AS gp_pii_scrubbing_enabled,
         gp.response_cache_ttl_sec AS gp_response_cache_ttl_sec,
         gp.cb_failure_threshold AS gp_cb_failure_threshold,
         gp.cb_open_seconds AS gp_cb_open_seconds,
         gp.connect_timeout_ms AS gp_connect_timeout_ms,
         gp.read_timeout_ms AS gp_read_timeout_ms,
         gp.write_timeout_ms AS gp_write_timeout_ms,
         gp.safe_retry_max_attempts AS gp_safe_retry_max_attempts,
         gp.mobile_attestation_mode AS gp_mobile_attestation_mode,
         gp.android_package_names AS gp_android_package_names,
         gp.android_cert_sha256_digests AS gp_android_cert_sha256_digests,
         gp.android_require_strong_integrity AS gp_android_require_strong_integrity,
         gp.ios_team_id AS gp_ios_team_id,
         gp.ios_bundle_ids AS gp_ios_bundle_ids,
         gp.attestation_nonce_ttl_sec AS gp_attestation_nonce_ttl_sec
  FROM api_services s
  INNER JOIN tenants t ON t.id = s.tenant_id
  LEFT JOIN gateway_security_policies gp ON gp.service_id = s.id`;
function mapProductionPolicyFromRow(r) {
  if (!r.gp_service_id) return void 0;
  return {
    killSwitchEnabled: Boolean(r.gp_kill_switch_enabled),
    killSwitchRetryAfterSec: Number(r.gp_kill_switch_retry_after_sec ?? 120),
    rateLimitKeyStrategy: String(r.gp_rate_limit_key_strategy || "jwt_sub_tenant"),
    redisFailMode: String(r.gp_redis_fail_mode || "fail_open"),
    maxBodyBytes: Number(r.gp_max_body_bytes ?? 2097152),
    maxJsonDepth: Number(r.gp_max_json_depth ?? 16),
    ipAllowlistCidrs: Array.isArray(r.gp_ip_allowlist_cidrs) ? r.gp_ip_allowlist_cidrs.map(String) : [],
    ipDenylistCidrs: Array.isArray(r.gp_ip_denylist_cidrs) ? r.gp_ip_denylist_cidrs.map(String) : [],
    oasValidationMode: String(r.gp_oas_validation_mode || "shadow"),
    hmacSnapEnabled: Boolean(r.gp_hmac_snap_enabled),
    hmacTimestampWindowSec: Number(r.gp_hmac_timestamp_window_sec ?? 300),
    idempotencyRequired: Boolean(r.gp_idempotency_required),
    piiScrubbingEnabled: r.gp_pii_scrubbing_enabled === void 0 ? true : Boolean(r.gp_pii_scrubbing_enabled),
    responseCacheTtlSec: Number(r.gp_response_cache_ttl_sec ?? 0),
    cbFailureThreshold: Number(r.gp_cb_failure_threshold ?? 5),
    cbOpenSeconds: Number(r.gp_cb_open_seconds ?? 30),
    connectTimeoutMs: Number(r.gp_connect_timeout_ms ?? 1500),
    readTimeoutMs: Number(r.gp_read_timeout_ms ?? 8e3),
    writeTimeoutMs: Number(r.gp_write_timeout_ms ?? 5e3),
    safeRetryMaxAttempts: Number(r.gp_safe_retry_max_attempts ?? 2),
    mobileAttestationMode: String(r.gp_mobile_attestation_mode || "off"),
    androidPackageNames: Array.isArray(r.gp_android_package_names) ? r.gp_android_package_names.map(String) : [],
    androidCertSha256Digests: Array.isArray(r.gp_android_cert_sha256_digests) ? r.gp_android_cert_sha256_digests.map(String) : [],
    androidRequireStrongIntegrity: Boolean(r.gp_android_require_strong_integrity),
    iosTeamId: String(r.gp_ios_team_id || ""),
    iosBundleIds: Array.isArray(r.gp_ios_bundle_ids) ? r.gp_ios_bundle_ids.map(String) : [],
    attestationNonceTtlSec: Number(r.gp_attestation_nonce_ttl_sec ?? 180)
  };
}
function mapServiceRow(r) {
  const tenantSlug = String(r.tenant_slug || "tenant");
  const serviceSlug = String(r.slug || "service");
  const upstreamBaseUrl = String(r.upstream_base_url || "http://localhost:8080");
  const poolArr = Array.isArray(r.upstream_pool_json) ? r.upstream_pool_json : [];
  const derivedPeer = poolArr[0] || deriveUpstreamPoolEntry(upstreamBaseUrl) || "localhost:8080";
  const lastColon = derivedPeer.lastIndexOf(":");
  const host = lastColon > 0 ? derivedPeer.slice(0, lastColon) : derivedPeer;
  const port = lastColon > 0 ? Number(derivedPeer.slice(lastColon + 1)) || 80 : 80;
  const routes = Array.isArray(r.routes_json) ? r.routes_json : [];
  const corsRaw = r.cors_json && typeof r.cors_json === "object" && !Array.isArray(r.cors_json) ? r.cors_json : {};
  const uiConfigRaw = r.ui_config_json && typeof r.ui_config_json === "object" && !Array.isArray(r.ui_config_json) ? r.ui_config_json : {};
  const productionPolicy = mapProductionPolicyFromRow(r);
  return {
    id: String(r.id),
    tenantId: String(r.tenant_id),
    ownerUid: String(r.owner_uid || "postgres"),
    environment: String(r.environment || defaultEnv),
    name: String(r.name),
    slug: serviceSlug,
    version: String(r.version || "1.0.0"),
    description: String(r.description || ""),
    contextPath: String(r.context_path || `/t/${tenantSlug}/${serviceSlug}`),
    upstreamBaseUrl,
    status: r.status || "active",
    loadBalancerAlgo: String(r.load_balancer_algo || "round_robin"),
    rateLimitRpm: Number(r.rate_limit_rpm || 300),
    rateLimitBurst: Number(r.rate_limit_burst || 60),
    converterMode: String(r.converter_mode || "passthrough"),
    meshMtlsEnabled: Boolean(r.mesh_mtls_spiffe),
    oauthRequired: Boolean(r.oauth_required),
    pqcCipherSuite: String(r.pqc_cipher_suite || "TLSv1.3 / X25519MLKEM768 + ML-DSA-65"),
    policyFlows: Array.isArray(r.policy_flows_json) ? r.policy_flows_json : [],
    ...Object.keys(corsRaw).length > 0 ? { cors: corsRaw } : {},
    ...Object.keys(uiConfigRaw).length > 0 ? { uiConfig: uiConfigRaw } : {},
    ...productionPolicy ? { productionPolicy } : {},
    upstreamNodes: [
      {
        id: `${String(r.id)}_node_1`,
        host,
        port,
        weight: 1,
        activeConnections: 0,
        healthy: true,
        region: "primary",
        spiffeId: String(r.mesh_mtls_spiffe || `spiffe://aegisgate.mesh/ns/${tenantSlug}/sa/${serviceSlug}`)
      }
    ],
    routes,
    createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at || (/* @__PURE__ */ new Date()).toISOString())
  };
}
async function startServer() {
  await initDatastores();
  const app = express();
  app.disable("x-powered-by");
  app.use(express.json({ limit: "2mb" }));
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    next();
  });
  app.get("/api/system/mode", async (_req, res) => {
    const pgLive = await probePostgres();
    res.json({
      mode: pgLive ? "postgres" : "firestore",
      postgresConfigured: hasPostgresConfig,
      postgresConnected: pgLive,
      postgresErrorCode: !pgLive && hasPostgresConfig ? lastPgError?.code || "UNREACHABLE" : void 0,
      postgresHint: !pgLive && hasPostgresConfig ? lastPgError?.hint : void 0,
      redisConnected: redisReady,
      environment: defaultEnv,
      gatewayPublicUrl
    });
  });
  app.get("/api/health", async (_req, res) => {
    const pgLive = await probePostgres();
    res.json({
      ok: true,
      mode: pgLive ? "postgres" : "firestore",
      pg: pgLive,
      redis: redisReady
    });
  });
  app.get("/api/system/gateway-health", requireAuth, async (_req, res) => {
    const probeTarget = async (url) => {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 2500);
      const started = Date.now();
      try {
        const resp = await fetch(url, {
          method: "GET",
          redirect: "manual",
          signal: ctrl.signal
        });
        const latencyMs = Date.now() - started;
        const bodySnippet = (await resp.text().catch(() => "")).slice(0, 600);
        const serverHeader = resp.headers.get("server") || "";
        const hasAegisHeader = Array.from(resp.headers.keys()).some(
          (k) => k.toLowerCase().startsWith("x-aegis-")
        );
        const nginxBannerMatch = bodySnippet.match(/\b(nginx\/[\d.]+)\b/i);
        const serverBanner = serverHeader || (nginxBannerMatch ? nginxBannerMatch[1] : null);
        return {
          reachable: resp.ok,
          status: resp.status,
          latencyMs,
          fromGateway: hasAegisHeader || resp.ok && !/nginx/i.test(serverBanner || ""),
          serverBanner,
          error: resp.ok ? null : `HTTP ${resp.status}${serverBanner ? ` (${serverBanner})` : ""}`
        };
      } catch (err) {
        return {
          reachable: false,
          status: null,
          latencyMs: Date.now() - started,
          fromGateway: false,
          serverBanner: null,
          error: err instanceof Error && err.name === "AbortError" ? "timeout (2.5s)" : "unreachable"
        };
      } finally {
        clearTimeout(timer);
      }
    };
    const probeAdmin = async () => {
      const results = await Promise.all(
        gatewayAdminCandidates.map((base) => probeTarget(`${base}/readyz`))
      );
      return results.find((r) => r.reachable) || results[0];
    };
    const [dataPlane, admin] = await Promise.all([
      probeTarget(`${gatewayDataPlaneUrl}/healthz`),
      probeAdmin()
    ]);
    res.json({
      dataPlane,
      admin,
      gatewayDataPlaneUrl,
      checkedAt: (/* @__PURE__ */ new Date()).toISOString()
    });
  });
  app.get("/api/workspace", requireAuth, requirePostgres, async (req, res) => {
    const pool = pgPool;
    try {
      const [tenantsRes, servicesRes, oauthRes, auditRes, msgRes] = await Promise.all([
        pool.query("SELECT * FROM tenants ORDER BY created_at ASC LIMIT 100"),
        pool.query(
          `${SERVICE_SELECT_SQL}
           ORDER BY s.created_at DESC
           LIMIT 200`
        ),
        pool.query("SELECT * FROM control_plane_oauth_clients ORDER BY created_at DESC LIMIT 100"),
        pool.query(
          `SELECT a.*, s.name AS api_name
           FROM gateway_audit_events a
           LEFT JOIN api_services s ON s.id = a.service_id
           ORDER BY a.created_at DESC
           LIMIT 100`
        ),
        pool.query("SELECT * FROM control_plane_broadcast_messages ORDER BY created_at DESC LIMIT 50")
      ]);
      res.json({
        role: req.userRole,
        provider: req.userProvider,
        canMutate: req.canMutate,
        tenants: tenantsRes.rows.map(mapTenantRow),
        services: servicesRes.rows.map(mapServiceRow),
        oauthClients: oauthRes.rows.map((r) => ({
          id: String(r.id),
          tenantId: String(r.tenant_id),
          ownerUid: String(r.owner_uid || "postgres"),
          name: String(r.name),
          clientIdPublic: String(r.client_id_public),
          secretPrefix: String(r.secret_prefix),
          grantTypes: Array.isArray(r.grant_types) ? r.grant_types : ["client_credentials"],
          scopes: Array.isArray(r.scopes) ? r.scopes : ["api:read"],
          status: r.status === "revoked" ? "revoked" : "active",
          createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at)
        })),
        auditEvents: auditRes.rows.map((r) => ({
          id: `aud_${String(r.id)}`,
          apiId: r.service_id ? String(r.service_id) : void 0,
          apiName: r.api_name ? String(r.api_name) : void 0,
          actor: String(r.actor),
          event: String(r.event_type),
          category: String(r.category),
          environment: defaultEnv,
          timestamp: r.created_at instanceof Date ? r.created_at.toLocaleTimeString() : String(r.created_at),
          detail: String(r.detail)
        })),
        broadcastMessages: msgRes.rows.map((r) => ({
          id: String(r.id),
          title: String(r.title),
          channel: String(r.channel),
          audience: String(r.audience),
          body: String(r.body),
          sentAt: String(r.sent_at)
        }))
      });
    } catch (err) {
      console.error("[aegisgate-cp] workspace load error:", err instanceof Error ? err.message : "unknown");
      res.status(500).json({ error: "Failed to load workspace from PostgreSQL." });
    }
  });
  app.post("/api/tenants", requireAuth, requireAdmin, requirePostgres, async (req, res) => {
    const check = validateTenantInput(req.body || {});
    if (!check.ok) {
      res.status(400).json({ error: check.error });
      return;
    }
    const { name, slug, plan, status, pqcProfile, rateLimitRpm } = check.data;
    const pool = pgPool;
    try {
      const insertRes = await pool.query(
        `INSERT INTO tenants (slug, name, tier, pqc_profile, rate_limit_rpm, status)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING *`,
        [slug, name, plan, pqcProfile, rateLimitRpm, status]
      );
      const tenant = mapTenantRow(insertRes.rows[0]);
      await appendPgAudit({
        tenantId: tenant.id,
        actor: req.decodedToken?.email || "admin",
        eventType: "TENANT_CREATED",
        category: "PORTAL",
        detail: `Provisioned tenant "${tenant.name}" (/t/${tenant.slug}) in PostgreSQL.`
      });
      await notifyGatewayConfigChanged("tenant_created");
      res.status(201).json(tenant);
    } catch (err) {
      const pgErr = err;
      if (pgErr?.code === "23505") {
        res.status(409).json({ error: `A tenant with slug "${slug}" already exists.` });
        return;
      }
      res.status(500).json({ error: "Failed to create tenant in PostgreSQL." });
    }
  });
  app.patch("/api/tenants/:id", requireAuth, requireAdmin, requirePostgres, async (req, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: "Invalid tenant ID." });
      return;
    }
    const body = req.body || {};
    const updates = [];
    const values = [];
    if (body.pqcProfile !== void 0) {
      const pqc = normalizePqcProfile(body.pqcProfile);
      values.push(pqc);
      updates.push(`pqc_profile = $${values.length}`);
    }
    if (body.status === "active" || body.status === "suspended") {
      values.push(body.status);
      updates.push(`status = $${values.length}`);
    }
    if (updates.length === 0) {
      res.status(400).json({ error: "No valid tenant fields provided to update." });
      return;
    }
    values.push(id);
    const pool = pgPool;
    try {
      const updateRes = await pool.query(
        `UPDATE tenants SET ${updates.join(", ")}, updated_at = NOW()
         WHERE id = $${values.length}
         RETURNING *`,
        values
      );
      if (updateRes.rowCount === 0) {
        res.status(404).json({ error: "Tenant not found." });
        return;
      }
      if (body.pqcProfile !== void 0) {
        const cipherLabel = pqcCipherLabelForProfile(normalizePqcProfile(body.pqcProfile));
        await pool.query(
          `UPDATE api_services SET pqc_cipher_suite = $1, updated_at = NOW() WHERE tenant_id = $2`,
          [cipherLabel, id]
        );
      }
      await appendPgAudit({
        tenantId: id,
        actor: req.decodedToken?.email || "admin",
        eventType: body.pqcProfile !== void 0 ? "PQC_TLS_UPDATED" : "TENANT_STATUS_UPDATED",
        category: body.pqcProfile !== void 0 ? "SECURITY" : "PORTAL",
        detail: `Updated tenant ${id} settings in PostgreSQL.`
      });
      await notifyGatewayConfigChanged("tenant_updated");
      res.json(mapTenantRow(updateRes.rows[0]));
    } catch {
      res.status(500).json({ error: "Failed to update tenant in PostgreSQL." });
    }
  });
  app.delete("/api/tenants/:id", requireAuth, requireAdmin, requirePostgres, async (req, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: "Invalid tenant ID." });
      return;
    }
    try {
      const delRes = await pgPool.query("DELETE FROM tenants WHERE id = $1 RETURNING name", [id]);
      if (delRes.rowCount === 0) {
        res.status(404).json({ error: "Tenant not found." });
        return;
      }
      await appendPgAudit({
        actor: req.decodedToken?.email || "admin",
        eventType: "TENANT_DELETED",
        category: "PORTAL",
        detail: `Deleted tenant "${String(delRes.rows[0].name)}" from PostgreSQL.`
      });
      await notifyGatewayConfigChanged("tenant_deleted");
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: "Failed to delete tenant." });
    }
  });
  app.post("/api/services", requireAuth, requireAdmin, requirePostgres, async (req, res) => {
    const body = req.body || {};
    const tenantId = typeof body.tenantId === "string" ? body.tenantId.trim() : "";
    if (!isValidUuid(tenantId)) {
      res.status(400).json({ error: "Valid tenantId UUID is required." });
      return;
    }
    const name = typeof body.name === "string" ? body.name.trim().slice(0, 120) : "";
    if (!name) {
      res.status(400).json({ error: "Service name is required." });
      return;
    }
    const slug = normalizeSlug(typeof body.slug === "string" && body.slug ? body.slug : name, "service");
    const version = typeof body.version === "string" && body.version.trim() ? body.version.trim().slice(0, 32) : "1.0.0";
    const description = typeof body.description === "string" ? body.description.trim().slice(0, 600) : "";
    const environment = typeof body.environment === "string" && ["prod", "staging", "dev"].includes(body.environment) ? body.environment : defaultEnv;
    const upstreamBaseUrl = typeof body.upstreamBaseUrl === "string" ? body.upstreamBaseUrl.trim().replace(/\/+$/, "").slice(0, 300) : "";
    const upstreamPeer = deriveUpstreamPoolEntry(upstreamBaseUrl);
    if (!upstreamPeer) {
      res.status(400).json({ error: "A valid http:// or https:// upstreamBaseUrl is required." });
      return;
    }
    const patch = sanitizeServicePatch(body);
    const routes = Array.isArray(body.routes) ? body.routes.slice(0, 40) : [];
    const policyFlows = Array.isArray(body.policyFlows) ? body.policyFlows.slice(0, 30) : [];
    const client = await pgPool.connect();
    try {
      await client.query("BEGIN");
      const tenantRes = await client.query("SELECT slug FROM tenants WHERE id = $1", [tenantId]);
      if (tenantRes.rowCount === 0) {
        await client.query("ROLLBACK");
        res.status(404).json({ error: "Target tenant not found in PostgreSQL." });
        return;
      }
      const tenantSlug = tenantRes.rows[0].slug;
      const contextPath = normalizeContextPath(
        tenantSlug,
        slug,
        typeof body.contextPath === "string" ? body.contextPath : void 0
      );
      const spiffe = patch.meshMtlsEnabled ? `spiffe://aegisgate.mesh/ns/${tenantSlug}/sa/${slug}` : null;
      const insertRes = await client.query(
        `INSERT INTO api_services (
            tenant_id, slug, name, version, environment, context_path, upstream_base_url,
            load_balancer_algo, rate_limit_rpm, rate_limit_burst, converter_mode,
            oauth_required, mesh_mtls_spiffe, pqc_cipher_suite, policy_flows_json,
            upstream_pool_json, routes_json, description, owner_uid, status
         ) VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            $8, $9, $10, $11,
            $12, $13, $14, $15::jsonb,
            $16::jsonb, $17::jsonb, $18, $19, $20
         )
         ON CONFLICT (tenant_id, slug, environment) DO UPDATE SET
            name = EXCLUDED.name,
            version = EXCLUDED.version,
            context_path = EXCLUDED.context_path,
            upstream_base_url = EXCLUDED.upstream_base_url,
            load_balancer_algo = EXCLUDED.load_balancer_algo,
            rate_limit_rpm = EXCLUDED.rate_limit_rpm,
            rate_limit_burst = EXCLUDED.rate_limit_burst,
            converter_mode = EXCLUDED.converter_mode,
            oauth_required = EXCLUDED.oauth_required,
            mesh_mtls_spiffe = EXCLUDED.mesh_mtls_spiffe,
            pqc_cipher_suite = EXCLUDED.pqc_cipher_suite,
            policy_flows_json = EXCLUDED.policy_flows_json,
            upstream_pool_json = EXCLUDED.upstream_pool_json,
            routes_json = EXCLUDED.routes_json,
            description = EXCLUDED.description,
            status = EXCLUDED.status,
            updated_at = NOW()
         RETURNING *`,
        [
          tenantId,
          slug,
          name,
          version,
          environment,
          contextPath,
          upstreamBaseUrl,
          patch.loadBalancerAlgo || "round_robin",
          patch.rateLimitRpm || 300,
          patch.rateLimitBurst || 60,
          patch.converterMode || "passthrough",
          patch.oauthRequired ?? false,
          spiffe,
          patch.pqcCipherSuite || "TLSv1.3 / X25519MLKEM768 + ML-DSA-65",
          JSON.stringify(policyFlows),
          JSON.stringify([upstreamPeer]),
          JSON.stringify(routes),
          description,
          req.decodedToken?.uid || "",
          patch.status || "active"
        ]
      );
      const savedRow = insertRes.rows[0];
      await client.query(
        `INSERT INTO gateway_security_policies (service_id)
         VALUES ($1)
         ON CONFLICT (service_id) DO NOTHING`,
        [savedRow.id]
      );
      await client.query("COMMIT");
      await appendPgAudit({
        tenantId,
        serviceId: String(savedRow.id),
        actor: req.decodedToken?.email || "admin",
        eventType: "OPENAPI_IMPORTED",
        category: "DEPLOYMENT",
        detail: `Synced "${name}" (${routes.length} routes, ${contextPath} -> ${upstreamPeer}) to PostgreSQL.`
      });
      await notifyGatewayConfigChanged("service_upserted");
      res.status(201).json(mapServiceRow({ ...savedRow, tenant_slug: tenantSlug }));
    } catch {
      await client.query("ROLLBACK").catch(() => void 0);
      res.status(500).json({ error: "Failed to save service to PostgreSQL." });
    } finally {
      client.release();
    }
  });
  app.patch("/api/services/:id", requireAuth, requireAdmin, requirePostgres, async (req, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: "Invalid service ID." });
      return;
    }
    const patch = sanitizeServicePatch(req.body || {});
    const sets = [];
    const vals = [];
    const add = (col, val, cast = "") => {
      vals.push(val);
      sets.push(`${col} = $${vals.length}${cast}`);
    };
    if (patch.name !== void 0) add("name", patch.name);
    if (patch.version !== void 0) add("version", patch.version);
    if (patch.description !== void 0) add("description", patch.description);
    if (patch.contextPath !== void 0) add("context_path", patch.contextPath);
    if (patch.status !== void 0) add("status", patch.status);
    if (patch.upstreamBaseUrl !== void 0) add("upstream_base_url", patch.upstreamBaseUrl);
    if (patch.upstreamPool !== void 0) add("upstream_pool_json", JSON.stringify(patch.upstreamPool), "::jsonb");
    if (patch.loadBalancerAlgo !== void 0) add("load_balancer_algo", patch.loadBalancerAlgo);
    if (patch.rateLimitRpm !== void 0) add("rate_limit_rpm", patch.rateLimitRpm);
    if (patch.rateLimitBurst !== void 0) add("rate_limit_burst", patch.rateLimitBurst);
    if (patch.converterMode !== void 0) add("converter_mode", patch.converterMode);
    if (patch.oauthRequired !== void 0) add("oauth_required", patch.oauthRequired);
    if (patch.pqcCipherSuite !== void 0) add("pqc_cipher_suite", patch.pqcCipherSuite);
    if (patch.meshMtlsEnabled !== void 0) {
      add("mesh_mtls_spiffe", patch.meshMtlsEnabled ? `spiffe://aegisgate.mesh/sa/${id}` : null);
    }
    if (patch.policyFlows !== void 0) {
      add("policy_flows_json", JSON.stringify(patch.policyFlows), "::jsonb");
    }
    if (patch.cors !== void 0) {
      add("cors_json", JSON.stringify(patch.cors), "::jsonb");
    }
    if (patch.routes !== void 0) {
      add("routes_json", JSON.stringify(patch.routes), "::jsonb");
    }
    if (patch.uiConfig !== void 0) {
      add("ui_config_json", JSON.stringify(patch.uiConfig), "::jsonb");
    }
    if (sets.length === 0 && !patch.productionPolicy) {
      res.status(400).json({ error: "No valid service fields provided to update." });
      return;
    }
    const client = await pgPool.connect();
    try {
      await client.query("BEGIN");
      if (sets.length > 0) {
        vals.push(id);
        const updateRes = await client.query(
          `UPDATE api_services s SET ${sets.join(", ")}, updated_at = NOW()
           WHERE s.id = $${vals.length}
           RETURNING s.id`,
          vals
        );
        if (updateRes.rowCount === 0) {
          await client.query("ROLLBACK");
          res.status(404).json({ error: "Service not found." });
          return;
        }
      } else {
        const existsRes = await client.query("SELECT id FROM api_services WHERE id = $1", [id]);
        if (existsRes.rowCount === 0) {
          await client.query("ROLLBACK");
          res.status(404).json({ error: "Service not found." });
          return;
        }
      }
      if (patch.productionPolicy) {
        const p = patch.productionPolicy;
        await client.query(
          `INSERT INTO gateway_security_policies (
             service_id, kill_switch_enabled, kill_switch_retry_after_sec,
             rate_limit_key_strategy, redis_fail_mode, max_body_bytes, max_json_depth,
             ip_allowlist_cidrs, ip_denylist_cidrs, oas_validation_mode,
             hmac_snap_enabled, hmac_timestamp_window_sec, idempotency_required,
             pii_scrubbing_enabled, response_cache_ttl_sec,
             cb_failure_threshold, cb_open_seconds,
             connect_timeout_ms, read_timeout_ms, write_timeout_ms,
             safe_retry_max_attempts, mobile_attestation_mode,
             android_package_names, android_cert_sha256_digests, android_require_strong_integrity,
             ios_team_id, ios_bundle_ids, attestation_nonce_ttl_sec, updated_at
           ) VALUES (
             $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
             $11, $12, $13, $14, $15, $16, $17, $18, $19, $20,
             $21, $22, $23, $24, $25, $26, $27, $28, NOW()
           )
           ON CONFLICT (service_id) DO UPDATE SET
             kill_switch_enabled = EXCLUDED.kill_switch_enabled,
             kill_switch_retry_after_sec = EXCLUDED.kill_switch_retry_after_sec,
             rate_limit_key_strategy = EXCLUDED.rate_limit_key_strategy,
             redis_fail_mode = EXCLUDED.redis_fail_mode,
             max_body_bytes = EXCLUDED.max_body_bytes,
             max_json_depth = EXCLUDED.max_json_depth,
             ip_allowlist_cidrs = EXCLUDED.ip_allowlist_cidrs,
             ip_denylist_cidrs = EXCLUDED.ip_denylist_cidrs,
             oas_validation_mode = EXCLUDED.oas_validation_mode,
             hmac_snap_enabled = EXCLUDED.hmac_snap_enabled,
             hmac_timestamp_window_sec = EXCLUDED.hmac_timestamp_window_sec,
             idempotency_required = EXCLUDED.idempotency_required,
             pii_scrubbing_enabled = EXCLUDED.pii_scrubbing_enabled,
             response_cache_ttl_sec = EXCLUDED.response_cache_ttl_sec,
             cb_failure_threshold = EXCLUDED.cb_failure_threshold,
             cb_open_seconds = EXCLUDED.cb_open_seconds,
             connect_timeout_ms = EXCLUDED.connect_timeout_ms,
             read_timeout_ms = EXCLUDED.read_timeout_ms,
             write_timeout_ms = EXCLUDED.write_timeout_ms,
             safe_retry_max_attempts = EXCLUDED.safe_retry_max_attempts,
             mobile_attestation_mode = EXCLUDED.mobile_attestation_mode,
             android_package_names = EXCLUDED.android_package_names,
             android_cert_sha256_digests = EXCLUDED.android_cert_sha256_digests,
             android_require_strong_integrity = EXCLUDED.android_require_strong_integrity,
             ios_team_id = EXCLUDED.ios_team_id,
             ios_bundle_ids = EXCLUDED.ios_bundle_ids,
             attestation_nonce_ttl_sec = EXCLUDED.attestation_nonce_ttl_sec,
             updated_at = NOW()`,
          [
            id,
            p.killSwitchEnabled,
            p.killSwitchRetryAfterSec,
            p.rateLimitKeyStrategy,
            p.redisFailMode,
            p.maxBodyBytes,
            p.maxJsonDepth,
            p.ipAllowlistCidrs,
            p.ipDenylistCidrs,
            p.oasValidationMode,
            p.hmacSnapEnabled,
            p.hmacTimestampWindowSec,
            p.idempotencyRequired,
            p.piiScrubbingEnabled,
            p.responseCacheTtlSec,
            p.cbFailureThreshold,
            p.cbOpenSeconds,
            p.connectTimeoutMs,
            p.readTimeoutMs,
            p.writeTimeoutMs,
            p.safeRetryMaxAttempts,
            p.mobileAttestationMode,
            p.androidPackageNames,
            p.androidCertSha256Digests,
            p.androidRequireStrongIntegrity,
            p.iosTeamId,
            p.iosBundleIds,
            p.attestationNonceTtlSec
          ]
        );
      }
      const freshRes = await client.query(`${SERVICE_SELECT_SQL} WHERE s.id = $1`, [id]);
      await client.query("COMMIT");
      await notifyGatewayConfigChanged("service_updated");
      res.json(mapServiceRow(freshRes.rows[0]));
    } catch {
      await client.query("ROLLBACK").catch(() => void 0);
      res.status(500).json({ error: "Failed to update service in PostgreSQL." });
    } finally {
      client.release();
    }
  });
  app.delete("/api/services/:id", requireAuth, requireAdmin, requirePostgres, async (req, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: "Invalid service ID." });
      return;
    }
    try {
      const delRes = await pgPool.query("DELETE FROM api_services WHERE id = $1 RETURNING name", [id]);
      if (delRes.rowCount === 0) {
        res.status(404).json({ error: "Service not found." });
        return;
      }
      await appendPgAudit({
        actor: req.decodedToken?.email || "admin",
        eventType: "API_DELETED",
        category: "DEPLOYMENT",
        detail: `Removed service "${String(delRes.rows[0].name)}" from PostgreSQL.`
      });
      await notifyGatewayConfigChanged("service_deleted");
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: "Failed to delete service." });
    }
  });
  app.post("/api/oauth-clients", requireAuth, requireAdmin, requirePostgres, async (req, res) => {
    const body = req.body || {};
    const tenantId = typeof body.tenantId === "string" ? body.tenantId.trim() : "";
    const name = typeof body.name === "string" ? body.name.trim().slice(0, 100) : "";
    if (!isValidUuid(tenantId) || !name) {
      res.status(400).json({ error: "Valid tenantId and name are required." });
      return;
    }
    const clientIdPublic = `ag_cli_${crypto2.randomBytes(10).toString("hex")}`;
    const rawSecret = `ag_sec_${crypto2.randomBytes(20).toString("hex")}`;
    const secretPrefix = rawSecret.slice(0, 12);
    const hashed = hashOAuthSecret(rawSecret);
    const grantTypes = Array.isArray(body.grantTypes) ? body.grantTypes.filter((g) => typeof g === "string").slice(0, 4) : ["client_credentials"];
    const scopes = Array.isArray(body.scopes) ? body.scopes.filter((s) => typeof s === "string").map((s) => s.trim()).filter(Boolean).slice(0, 12) : ["api:read"];
    try {
      const insertRes = await pgPool.query(
        `INSERT INTO control_plane_oauth_clients (tenant_id, owner_uid, name, client_id_public, secret_prefix, secret_hash, grant_types, scopes, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active')
         RETURNING *`,
        [
          tenantId,
          req.decodedToken?.uid || "",
          name,
          clientIdPublic,
          secretPrefix,
          hashed.formatted,
          grantTypes,
          scopes
        ]
      );
      const r = insertRes.rows[0];
      await appendPgAudit({
        tenantId,
        actor: req.decodedToken?.email || "admin",
        eventType: "OAUTH2_CLIENT_CREATED",
        category: "SECURITY",
        detail: `Issued OAuth2 client "${name}" with salted SHA-256 secret hash.`
      });
      res.status(201).json({
        client: {
          id: String(r.id),
          tenantId: String(r.tenant_id),
          ownerUid: String(r.owner_uid),
          name: String(r.name),
          clientIdPublic: String(r.client_id_public),
          secretPrefix: String(r.secret_prefix),
          grantTypes: r.grant_types,
          scopes: r.scopes,
          status: r.status,
          createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at)
        },
        clientSecret: rawSecret
      });
    } catch {
      res.status(500).json({ error: "Failed to create OAuth2 client in PostgreSQL." });
    }
  });
  app.patch("/api/oauth-clients/:id/revoke", requireAuth, requireAdmin, requirePostgres, async (req, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: "Invalid client ID." });
      return;
    }
    try {
      const upd = await pgPool.query(
        `UPDATE control_plane_oauth_clients SET status = 'revoked', updated_at = NOW() WHERE id = $1 RETURNING id, client_id_public, tenant_id`,
        [id]
      );
      if (upd.rowCount === 0) {
        res.status(404).json({ error: "OAuth2 client not found." });
        return;
      }
      const pubId = String(upd.rows[0].client_id_public);
      if (redisClient && redisReady) {
        await redisClient.set(`aegis:revoked:sub:${pubId}`, "1", "EX", 86400 * 30).catch(() => void 0);
      }
      await appendPgAudit({
        tenantId: String(upd.rows[0].tenant_id),
        actor: req.decodedToken?.email || "admin",
        eventType: "OAUTH2_CLIENT_REVOKED",
        category: "SECURITY",
        detail: `Revoked OAuth2 client ${pubId} (and published Redis revocation flag).`
      });
      res.json({ ok: true, revokedClientId: pubId });
    } catch {
      res.status(500).json({ error: "Failed to revoke OAuth2 client." });
    }
  });
  app.get("/api/oauth/metadata", (_req, res) => {
    res.json({
      issuer: oauthJwtIssuer,
      token_endpoint: `${gatewayPublicUrl}/oauth/token`,
      control_plane_token_endpoint: "/api/oauth/token",
      jwt_secret_configured: oauthJwtSecretConfigured,
      grant_types_supported: ["client_credentials"],
      token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
      algorithm: "HS256"
    });
  });
  app.post("/api/oauth/token", express.urlencoded({ extended: false }), async (req, res) => {
    if (!pgPool || !pgReady || !pgSchemaReady) {
      res.status(503).json({
        error: "server_unavailable",
        error_description: "PostgreSQL is not connected; OAuth2 token server requires PostgreSQL."
      });
      return;
    }
    const authHeader = String(req.headers.authorization || "");
    let clientId = "";
    let clientSecret = "";
    if (authHeader.startsWith("Basic ")) {
      try {
        const pair = Buffer.from(authHeader.slice(6).trim(), "base64").toString("utf8");
        const idx = pair.indexOf(":");
        if (idx > 0) {
          clientId = pair.slice(0, idx).trim();
          clientSecret = pair.slice(idx + 1).trim();
        }
      } catch {
      }
    }
    const body = req.body || {};
    const grantType = typeof body.grant_type === "string" ? body.grant_type.trim() : "";
    if (!clientId && typeof body.client_id === "string") clientId = body.client_id.trim();
    if (!clientSecret && typeof body.client_secret === "string") clientSecret = body.client_secret.trim();
    const requestedScope = typeof body.scope === "string" ? body.scope.trim() : "";
    if (grantType !== "client_credentials") {
      res.status(400).json({
        error: "unsupported_grant_type",
        error_description: "Only grant_type=client_credentials is supported."
      });
      return;
    }
    if (!clientId || !clientSecret) {
      res.status(401).json({
        error: "invalid_client",
        error_description: "Missing client_id or client_secret."
      });
      return;
    }
    try {
      const q = await pgPool.query(
        `SELECT t.slug AS tenant_slug, c.scopes, c.name, c.secret_hash, c.status
         FROM control_plane_oauth_clients c
         INNER JOIN tenants t ON t.id = c.tenant_id
         WHERE c.client_id_public = $1
           AND c.status = 'active'
           AND t.status = 'active'
         LIMIT 1`,
        [clientId]
      );
      if (q.rowCount === 0) {
        res.status(401).json({
          error: "invalid_client",
          error_description: "Invalid or revoked OAuth2 client credentials."
        });
        return;
      }
      const row = q.rows[0];
      const storedHash = String(row.secret_hash || "");
      if (!verifyOAuthSecret(clientSecret, storedHash)) {
        res.status(401).json({
          error: "invalid_client",
          error_description: "Invalid client credentials."
        });
        return;
      }
      const allowedScopes = Array.isArray(row.scopes) ? row.scopes.map((s) => String(s)) : [];
      let grantedScopes = allowedScopes;
      if (requestedScope) {
        const reqList = requestedScope.split(/\s+/).filter(Boolean);
        for (const s of reqList) {
          if (!allowedScopes.includes(s)) {
            res.status(400).json({
              error: "invalid_scope",
              error_description: `Requested scope "${s}" exceeds registered client scopes.`
            });
            return;
          }
        }
        grantedScopes = reqList;
      }
      const nowTs = Math.floor(Date.now() / 1e3);
      const expiresIn = 3600;
      const jti = crypto2.randomUUID();
      const tenantSlug = String(row.tenant_slug);
      const scopeStr = grantedScopes.join(" ");
      const claims = {
        sub: clientId,
        jti,
        tenant_id: tenantSlug,
        scope: scopeStr,
        iss: oauthJwtIssuer,
        iat: nowTs,
        exp: nowTs + expiresIn
      };
      if (oauthJwtAudience) {
        claims.aud = oauthJwtAudience;
      }
      const accessToken = signJwtHs256(claims, oauthJwtSecretBytes);
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Pragma", "no-cache");
      res.json({
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: expiresIn,
        scope: scopeStr,
        tenant_id: tenantSlug,
        jti,
        jwt_secret_synced: oauthJwtSecretConfigured
      });
    } catch {
      res.status(500).json({ error: "server_error", error_description: "Token exchange failed." });
    }
  });
  app.post("/api/oauth/revoke", requireAuth, requireAdmin, async (req, res) => {
    const body = req.body || {};
    const targetType = body.targetType === "sub" ? "sub" : "jti";
    const identifier = typeof body.identifier === "string" ? body.identifier.trim().slice(0, 128) : "";
    if (!identifier) {
      res.status(400).json({ error: "Identifier (jti or sub) is required." });
      return;
    }
    if (!redisClient || !redisReady) {
      res.status(503).json({ error: "Redis is not connected; token revocation list requires Redis." });
      return;
    }
    try {
      const redisKey = targetType === "sub" ? `aegis:revoked:sub:${identifier}` : `aegis:revoked:jti:${identifier}`;
      await redisClient.set(redisKey, "1", "EX", 86400 * 30);
      if (pgPool && pgReady && pgSchemaReady) {
        await appendPgAudit({
          actor: req.decodedToken?.email || "admin",
          eventType: "TOKEN_REVOKED",
          category: "SECURITY",
          detail: `Revoked ${targetType}=${identifier} in Redis.`
        });
      }
      res.json({ ok: true, key: redisKey });
    } catch {
      res.status(500).json({ error: "Failed to revoke token in Redis." });
    }
  });
  app.get("/api/services/:id/subscriptions", requireAuth, requirePostgres, async (req, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: "Invalid service ID." });
      return;
    }
    try {
      const q = await pgPool.query(
        `SELECT sub.id, sub.plan_id, sub.consumer_name, sub.key_prefix, sub.scopes, sub.status, sub.created_at,
                p.name AS plan_name, p.security_type, p.rate_limit_rpm
         FROM api_subscriptions sub
         INNER JOIN api_plans p ON p.id = sub.plan_id
         WHERE p.service_id = $1
         ORDER BY sub.created_at DESC
         LIMIT 50`,
        [id]
      );
      res.json({
        subscriptions: q.rows.map((r) => ({
          id: String(r.id),
          planId: String(r.plan_id),
          planName: String(r.plan_name),
          securityType: String(r.security_type),
          rateLimitRpm: Number(r.rate_limit_rpm || 0),
          consumerName: String(r.consumer_name),
          keyPrefix: String(r.key_prefix),
          scopes: Array.isArray(r.scopes) ? r.scopes : [],
          status: String(r.status),
          createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at)
        }))
      });
    } catch {
      res.status(500).json({ error: "Failed to load API subscriptions." });
    }
  });
  app.post("/api/services/:id/subscriptions", requireAuth, requireAdmin, requirePostgres, async (req, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: "Invalid service ID." });
      return;
    }
    const body = req.body || {};
    const consumerName = typeof body.consumerName === "string" && body.consumerName.trim() ? body.consumerName.trim().slice(0, 120) : req.decodedToken?.email || "portal-consumer";
    const planName = typeof body.planName === "string" && body.planName.trim() ? body.planName.trim().slice(0, 100) : "Standard API Key Plan";
    const securityType = body.securityType === "KEY_LESS" || body.securityType === "API_KEY" || body.securityType === "OAUTH2" || body.securityType === "JWT" ? body.securityType : "API_KEY";
    const rateLimitRpm = Number.isFinite(Number(body.rateLimitRpm)) ? Math.max(10, Math.min(1e5, Math.round(Number(body.rateLimitRpm)))) : 300;
    const quotaPerDay = Number.isFinite(Number(body.quotaPerDay)) ? Math.max(100, Math.min(1e7, Math.round(Number(body.quotaPerDay)))) : 5e4;
    const client = await pgPool.connect();
    try {
      await client.query("BEGIN");
      const svcRes = await client.query(
        "SELECT tenant_id, name FROM api_services WHERE id = $1 LIMIT 1",
        [id]
      );
      if (svcRes.rowCount === 0) {
        await client.query("ROLLBACK");
        res.status(404).json({ error: "Service not found." });
        return;
      }
      const tenantId = String(svcRes.rows[0].tenant_id);
      let planId;
      const existingPlan = await client.query(
        `SELECT id FROM api_plans WHERE service_id = $1 AND name = $2 LIMIT 1`,
        [id, planName]
      );
      if (existingPlan.rowCount && existingPlan.rows[0]) {
        planId = String(existingPlan.rows[0].id);
      } else {
        const insPlan = await client.query(
          `INSERT INTO api_plans (service_id, name, security_type, rate_limit_rpm, quota_per_day, validation_mode, status)
           VALUES ($1, $2, $3, $4, $5, 'AUTO', 'PUBLISHED')
           RETURNING id`,
          [id, planName, securityType, rateLimitRpm, quotaPerDay]
        );
        planId = String(insPlan.rows[0].id);
      }
      const rawApiKey = `ag_key_${crypto2.randomBytes(20).toString("hex")}`;
      const keyPrefix = rawApiKey.slice(0, 12);
      const apiKeySha256 = hashApiKeySha256(rawApiKey);
      const insSub = await client.query(
        `INSERT INTO api_subscriptions (plan_id, tenant_id, consumer_name, key_prefix, api_key_sha256, scopes, status)
         VALUES ($1, $2, $3, $4, $5, $6, 'ACTIVE')
         RETURNING id, plan_id, consumer_name, key_prefix, scopes, status, created_at`,
        [planId, tenantId, consumerName, keyPrefix, apiKeySha256, ["api:read"]]
      );
      await client.query("COMMIT");
      const r = insSub.rows[0];
      await appendPgAudit({
        tenantId,
        serviceId: id,
        actor: req.decodedToken?.email || "admin",
        eventType: "API_KEY_ISSUED",
        category: "PLAN",
        detail: `Issued SHA-256 API key (${keyPrefix}...) for plan "${planName}".`
      });
      res.status(201).json({
        subscription: {
          id: String(r.id),
          planId: String(r.plan_id),
          planName,
          securityType,
          rateLimitRpm,
          consumerName: String(r.consumer_name),
          keyPrefix: String(r.key_prefix),
          scopes: Array.isArray(r.scopes) ? r.scopes : [],
          status: String(r.status),
          createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at)
        },
        apiKey: rawApiKey
      });
    } catch {
      await client.query("ROLLBACK").catch(() => void 0);
      res.status(500).json({ error: "Failed to issue API key subscription." });
    } finally {
      client.release();
    }
  });
  app.delete("/api/subscriptions/:id", requireAuth, requireAdmin, requirePostgres, async (req, res) => {
    const { id } = req.params;
    if (!isValidUuid(id)) {
      res.status(400).json({ error: "Invalid subscription ID." });
      return;
    }
    try {
      const upd = await pgPool.query(
        `UPDATE api_subscriptions sub
         SET status = 'REVOKED'
         FROM tenants t
         WHERE sub.id = $1 AND t.id = sub.tenant_id
         RETURNING sub.api_key_sha256, t.slug AS tenant_slug, sub.tenant_id`,
        [id]
      );
      if (upd.rowCount === 0) {
        res.status(404).json({ error: "Subscription not found." });
        return;
      }
      const { api_key_sha256: keyHash, tenant_slug: tenantSlug, tenant_id: tenantId } = upd.rows[0];
      if (redisClient && redisReady) {
        await redisClient.del(`aegis:apikey:${tenantSlug}:${keyHash}`).catch(() => void 0);
      }
      await appendPgAudit({
        tenantId,
        actor: req.decodedToken?.email || "admin",
        eventType: "API_KEY_REVOKED",
        category: "PLAN",
        detail: `Revoked API key subscription ${id}.`
      });
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: "Failed to revoke subscription." });
    }
  });
  app.get("/api/analytics/overview", requireAuth, requirePostgres, async (req, res) => {
    const serviceIdParam = typeof req.query.serviceId === "string" ? req.query.serviceId.trim() : "";
    const filterServiceId = serviceIdParam && isValidUuid(serviceIdParam) ? serviceIdParam : null;
    try {
      const whereClause = filterServiceId ? "WHERE service_id = $1" : "";
      const params = filterServiceId ? [filterServiceId] : [];
      const aggRes = await pgPool.query(
        `SELECT
           COUNT(*)::int AS total_requests,
           COUNT(*) FILTER (WHERE status >= 200 AND status < 300)::int AS ok_2xx,
           COUNT(*) FILTER (WHERE status >= 400 AND status < 500)::int AS err_4xx,
           COUNT(*) FILTER (WHERE status >= 500)::int AS err_5xx,
           COALESCE(AVG(latency_ms), 0)::float AS avg_latency_ms,
           COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms), 0)::float AS p95_latency_ms
         FROM gateway_access_logs
         ${whereClause}`,
        params
      );
      const pathRes = await pgPool.query(
        `SELECT
           route_template,
           method,
           COUNT(*)::int AS hits,
           COALESCE(AVG(latency_ms), 0)::int AS avg_latency_ms,
           COUNT(*) FILTER (WHERE status >= 400)::int AS errors
         FROM gateway_access_logs
         ${whereClause}
         GROUP BY route_template, method
         ORDER BY hits DESC
         LIMIT 20`,
        params
      );
      const timelineRes = await pgPool.query(
        `SELECT
           TO_CHAR(DATE_TRUNC('hour', created_at), 'HH24:00') AS bucket,
           COUNT(*)::int AS hits,
           COUNT(*) FILTER (WHERE status >= 400)::int AS errors
         FROM gateway_access_logs
         ${whereClause}
         ${whereClause ? "AND" : "WHERE"} created_at >= NOW() - INTERVAL '24 hours'
         GROUP BY DATE_TRUNC('hour', created_at)
         ORDER BY DATE_TRUNC('hour', created_at) ASC`,
        params
      );
      let gatewayReachable = false;
      let prometheus = {
        requests: [],
        totalRequests: 0,
        rateLimitedTotal: 0,
        circuitOpenTotal: 0,
        droppedLogsTotal: 0
      };
      let configChecksum = "";
      let adminStatus = "unreachable";
      try {
        const [metricsRes, readyRes, versionRes] = await Promise.all([
          fetchGatewayAdmin("/metrics", 2e3),
          fetchGatewayAdmin("/readyz", 2e3).catch(() => null),
          fetchGatewayAdmin("/config/version", 2e3).catch(() => null)
        ]);
        if (metricsRes.ok) {
          const text = await metricsRes.text();
          prometheus = parsePrometheusMetrics(text);
          gatewayReachable = true;
          adminStatus = readyRes && readyRes.ok ? "ready" : "degraded";
        }
        if (versionRes && versionRes.ok) {
          const verJson = await versionRes.json().catch(() => null);
          configChecksum = String(verJson?.checksum_sha256 || verJson?.config_checksum || "");
        }
      } catch {
        gatewayReachable = false;
      }
      const agg = aggRes.rows[0] || {};
      res.json({
        source: "postgres+prometheus",
        gatewayReachable,
        adminStatus,
        configChecksum,
        totals: {
          totalRequests: Number(agg.total_requests || 0),
          ok2xx: Number(agg.ok_2xx || 0),
          err4xx: Number(agg.err_4xx || 0),
          err5xx: Number(agg.err_5xx || 0),
          avgLatencyMs: Math.round(Number(agg.avg_latency_ms || 0)),
          p95LatencyMs: Math.round(Number(agg.p95_latency_ms || 0))
        },
        prometheus,
        paths: pathRes.rows.map((r) => ({
          routeTemplate: String(r.route_template),
          method: String(r.method),
          hits: Number(r.hits || 0),
          avgLatencyMs: Number(r.avg_latency_ms || 0),
          errors: Number(r.errors || 0)
        })),
        timeline: timelineRes.rows.map((r) => ({
          bucket: String(r.bucket),
          hits: Number(r.hits || 0),
          errors: Number(r.errors || 0)
        }))
      });
    } catch {
      res.status(500).json({ error: "Failed to load real gateway analytics." });
    }
  });
  app.get("/api/analytics/logs", requireAuth, requirePostgres, async (req, res) => {
    const serviceIdParam = typeof req.query.serviceId === "string" ? req.query.serviceId.trim() : "";
    const statusGroup = typeof req.query.status === "string" ? req.query.status.trim() : "all";
    const search = typeof req.query.q === "string" ? req.query.q.trim().slice(0, 120) : "";
    const rawLimit = Number(req.query.limit || 100);
    const limit = Number.isFinite(rawLimit) ? Math.max(10, Math.min(250, Math.round(rawLimit))) : 100;
    const conditions = [];
    const values = [];
    if (serviceIdParam && isValidUuid(serviceIdParam)) {
      values.push(serviceIdParam);
      conditions.push(`service_id = $${values.length}`);
    }
    if (statusGroup === "2xx") {
      conditions.push(`status >= 200 AND status < 300`);
    } else if (statusGroup === "4xx") {
      conditions.push(`status >= 400 AND status < 500`);
    } else if (statusGroup === "5xx") {
      conditions.push(`status >= 500`);
    }
    if (search) {
      values.push(`%${search}%`);
      conditions.push(`(path ILIKE $${values.length} OR method ILIKE $${values.length} OR upstream ILIKE $${values.length} OR trace_id ILIKE $${values.length})`);
    }
    values.push(limit);
    const whereSql = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    try {
      const q = await pgPool.query(
        `SELECT id, trace_id, service_id, tenant_slug, route_template, method, path, status, latency_ms, upstream, entrypoint, pqc_cipher, detail_scrubbed, created_at
         FROM gateway_access_logs
         ${whereSql}
         ORDER BY created_at DESC
         LIMIT $${values.length}`,
        values
      );
      res.json({
        logs: q.rows.map((r) => ({
          id: String(r.id),
          traceId: String(r.trace_id),
          apiId: r.service_id ? String(r.service_id) : "",
          tenantSlug: String(r.tenant_slug),
          routeTemplate: String(r.route_template),
          method: String(r.method),
          path: String(r.path),
          status: Number(r.status),
          latencyMs: Number(r.latency_ms || 0),
          upstreamNode: String(r.upstream || ""),
          entrypoint: String(r.entrypoint || "HTTP Proxy"),
          pqcCipher: String(r.pqc_cipher || "X25519MLKEM768"),
          detail: String(r.detail_scrubbed || ""),
          timestamp: r.created_at instanceof Date ? r.created_at.toLocaleTimeString() : String(r.created_at),
          createdAtIso: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at)
        }))
      });
    } catch {
      res.status(500).json({ error: "Failed to query gateway access logs." });
    }
  });
  app.post("/api/portal/execute", requireAuth, requirePostgres, async (req, res) => {
    const body = req.body || {};
    const serviceId = typeof body.serviceId === "string" ? body.serviceId.trim() : "";
    const methodRaw = typeof body.method === "string" ? body.method.toUpperCase() : "GET";
    const allowedMethods = /* @__PURE__ */ new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
    const relativePath = typeof body.path === "string" ? body.path : "/";
    const rawHeaders = body.headers && typeof body.headers === "object" && !Array.isArray(body.headers) ? body.headers : {};
    const requestBody = typeof body.body === "string" ? body.body : void 0;
    if (!isValidUuid(serviceId)) {
      res.status(400).json({ error: "Valid serviceId is required." });
      return;
    }
    if (!allowedMethods.has(methodRaw)) {
      res.status(400).json({ error: "Unsupported HTTP method." });
      return;
    }
    try {
      const svcRes = await pgPool.query(
        "SELECT context_path, slug FROM api_services WHERE id = $1 LIMIT 1",
        [serviceId]
      );
      if (svcRes.rowCount === 0) {
        res.status(404).json({ error: "API service not found." });
        return;
      }
      const contextPath = String(svcRes.rows[0].context_path || "");
      let targetUrl;
      try {
        targetUrl = buildSafeGatewayTargetUrl(gatewayDataPlaneUrl, contextPath, relativePath);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : "Invalid relative request path."
        });
        return;
      }
      const allowHeaderNames = /* @__PURE__ */ new Set([
        "authorization",
        "x-api-key",
        "content-type",
        "accept",
        "idempotency-key",
        "x-signature",
        "x-timestamp",
        "origin",
        "x-request-id"
      ]);
      const fwdHeaders = {};
      for (const [k, v] of Object.entries(rawHeaders)) {
        const lower = k.toLowerCase();
        if (allowHeaderNames.has(lower) && typeof v === "string" && !/[\r\n]/.test(v)) {
          fwdHeaders[k] = v.slice(0, 4096);
        }
      }
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 1e4);
      const started = Date.now();
      try {
        const upstreamRes = await fetch(targetUrl, {
          method: methodRaw,
          headers: fwdHeaders,
          body: methodRaw !== "GET" && methodRaw !== "DELETE" && methodRaw !== "OPTIONS" && requestBody ? requestBody : void 0,
          redirect: "manual",
          signal: ctrl.signal
        });
        const latencyMs = Date.now() - started;
        const text = await upstreamRes.text();
        const respHeaders = {};
        upstreamRes.headers.forEach((value, key) => {
          respHeaders[key] = value;
        });
        res.json({
          live: true,
          status: upstreamRes.status,
          statusText: upstreamRes.statusText || String(upstreamRes.status),
          latencyMs,
          targetUrl,
          headers: respHeaders,
          body: text.slice(0, 65536)
        });
      } catch (err) {
        const latencyMs = Date.now() - started;
        res.status(502).json({
          live: true,
          error: err instanceof Error && err.name === "AbortError" ? `Gateway timeout after 10s calling ${targetUrl}` : `Gateway unreachable at ${gatewayDataPlaneUrl}. Pastikan Rust data plane aktif dan dapat diakses dari container FE.`,
          targetUrl,
          latencyMs
        });
      } finally {
        clearTimeout(timer);
      }
    } catch {
      res.status(500).json({ error: "Failed to execute live portal request." });
    }
  });
  app.post("/api/broadcast-messages", requireAuth, requireAdmin, requirePostgres, async (req, res) => {
    const body = req.body || {};
    const title = typeof body.title === "string" ? body.title.trim().slice(0, 160) : "";
    const audience = typeof body.audience === "string" ? body.audience.trim().slice(0, 120) : "";
    const content = typeof body.body === "string" ? body.body.trim().slice(0, 2e3) : "";
    const channel = body.channel === "WEBHOOK" || body.channel === "EMAIL" ? body.channel : "PORTAL_NOTIFICATION";
    if (!title || !audience || !content) {
      res.status(400).json({ error: "Title, audience, and message body are required." });
      return;
    }
    const sentAt = (/* @__PURE__ */ new Date()).toLocaleTimeString();
    try {
      const ins = await pgPool.query(
        `INSERT INTO control_plane_broadcast_messages (title, channel, audience, body, sent_at)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING *`,
        [title, channel, audience, content, sentAt]
      );
      const r = ins.rows[0];
      await appendPgAudit({
        actor: req.decodedToken?.email || "admin",
        eventType: "BROADCAST_SENT",
        category: "PORTAL",
        detail: `Broadcast "${title}" to ${audience}.`
      });
      res.status(201).json({
        id: String(r.id),
        title: String(r.title),
        channel: String(r.channel),
        audience: String(r.audience),
        body: String(r.body),
        sentAt: String(r.sent_at)
      });
    } catch {
      res.status(500).json({ error: "Failed to send broadcast message." });
    }
  });
  app.post("/api/audit-events", requireAuth, requireAdmin, requirePostgres, async (req, res) => {
    const body = req.body || {};
    await appendPgAudit({
      tenantId: typeof body.tenantId === "string" ? body.tenantId : null,
      serviceId: typeof body.apiId === "string" ? body.apiId : null,
      actor: req.decodedToken?.email || "admin",
      eventType: typeof body.event === "string" ? body.event : "EVENT",
      category: typeof body.category === "string" ? body.category : "PROXY",
      detail: typeof body.detail === "string" ? body.detail : ""
    });
    res.status(201).json({ ok: true });
  });
  const isProd = process.env.NODE_ENV === "production";
  if (!isProd) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa"
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), "dist");
    app.use(
      express.static(distDir, {
        index: "index.html",
        setHeaders: (res, filePath) => {
          if (filePath.endsWith(".html")) {
            res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
          }
        }
      })
    );
    app.get(/^(?!\/api(?:\/|$)).*/, (_req, res) => {
      res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
      res.sendFile(path.join(distDir, "index.html"));
    });
  }
  const port = Number(process.env.PORT) || (isProd ? 8130 : 3e3);
  app.listen(port, "0.0.0.0", () => {
    console.log(
      `[aegisgate-cp] Control Plane listening on :${port} (mode=${pgReady ? "postgres" : "firestore"}, redis=${redisReady ? "connected" : "off"})`
    );
  });
}
void startServer();
