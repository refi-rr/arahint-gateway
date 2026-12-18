# AegisGate — Quantum-Resistant Multi-Tenant Rust API Gateway

**AegisGate** is a production-ready, multi-tenant API Gateway combining a high-performance **Rust Data Plane** (built on **Cloudflare Pingora**, **Hyper**, and **rustls-post-quantum**) with a **Gravitee-inspired Control Plane Dashboard** (React + TypeScript + Tailwind CSS on port `8300`), an interactive **Policy Studio Visual Canvas**, a **Developer Portal**, an **Animated Request Data Flow Simulator**, and an auto-generated **`.md` AI Agent Integration Guide**.

---

## Key Capabilities

### 1. Rust Data Plane (`gateway-rust/`)
- **Cloudflare Pingora & Hyper Runtime**: Zero-copy, multi-threaded async reverse proxy without building HTTP/TLS primitives from scratch.
- **Post-Quantum Cryptography (PQC)**: Hybrid **TLS 1.3 `X25519MLKEM768`** (NIST FIPS 203 ML-KEM + X25519) edge termination via `rustls-post-quantum`, plus **SPIFFE mTLS** for zero-trust service mesh upstreams.
- **Lock-Free Config Hot-Reload (`ArcSwap`)**: Syncs routing tables, access plans, policies, and revoked tokens from **Host PostgreSQL** every 15 seconds with zero dropped connections.
- **Autonomous Survival Mode**: Signs every valid config into a local **Last-Known-Good (LKG) HMAC-SHA256 snapshot** (`AEGIS_LKG_SNAPSHOT_PATH`). If PostgreSQL becomes temporarily unavailable, the gateway continues serving traffic uninterrupted.
- **External Host PostgreSQL & Host Redis Integration**: Connects directly to your existing PostgreSQL and Redis instances on the host machine (no `docker-compose` stack required).

### 2. Phase P0 + P1 Production Baseline (Hardening, Resilience & Compliance)
| Capability | Implementation |
| --- | --- |
| **Path Normalization & Anti-Smuggling** | Rejects `..`, `%2e%2e`, null bytes, duplicate `Content-Length`, and conflicting `Transfer-Encoding` before auth/routing. |
| **JWT JWKS Cache & Instant Revocation** | Verifies RS256/ES256/HS256 tokens using cached JWKS keys (`AEGIS_JWKS_URL`) and checks revoked `jti`/`sub` entries in real time. |
| **Signed Internal Identity Headers** | Strips client-spoofed `X-Internal-*` headers and injects HMAC-signed `X-Internal-Tenant`, `X-Internal-Subject`, and `X-Internal-Sig` for backends. |
| **BI SNAP / B2B HMAC-SHA512** | Optional timestamp-windowed HMAC-SHA512 signature verification (`X-SIGNATURE`, `X-TIMESTAMP`) with replay protection. |
| **UU PDP PII Log Scrubbing** | Automatically redacts `Authorization` tokens, API keys, Indonesian **NIK (16 digits)**, **NPWP**, credit card PANs, and phone numbers in logs. |
| **NAT-Safe Rate Limiting (Host Redis)** | Atomic Lua sliding-window counters keyed by `jwt_sub + tenant`, `api_key`, or `tenant_service` (never penalizing shared office/campus NAT IPs). |
| **Redis Outage Fail-Open / Fail-Closed** | Configurable per API: `fail_open` falls back to local in-memory quota; `fail_closed` returns strict `503` RFC 9457 Problem Details for payment/core APIs. |
| **Per-Upstream Circuit Breaker & Timeouts** | Distinct `connect`, `read`, and `write` timeouts, automatic circuit open/half-open recovery, and **Safe Retry Guard** (retries `GET`/`HEAD`/`OPTIONS` or `POST` only with `Idempotency-Key`). |
| **RFC 9457 Problem Details** | Standardized `application/problem+json` error envelopes with `trace_id`, `instance`, and zero stack-trace leakage. |
| **Day-2 Ops Governance** | Emergency **Kill-Switch**, **Dry-Run Diff**, **Maker-Checker (Four-Eyes)** approval workflow, and **1-Click Rollback (`N-1`)**. |

### 3. Control Plane Dashboard & Developer Portal (`src/`, Port `8300`)
- **Admin & Tenant Role Views**: Supports Google SSO and Email/Password authentication with role-based multi-tenant isolation.
- **OpenAPI 3.x / Swagger 2.0 Auto-Mapper & Manual JSON Presets**: Upload an `openapi.json` file (or customize a Sample JSON blueprint) to auto-register routes, plans, and Policy Studio flows.
- **Animated Request Data Flow Diagram**: Automatically launches right after a valid `openapi.json` import (and available anytime inside Policy Studio) to visualize live request/response packets moving through PQC TLS, Auth, Host Redis Rate Limit, Format Converter, Load Balancer, and Backend Upstream — including interactive `200 OK`, `401 Auth Denied`, and `429 Rate Limit` simulations.
- **Gravitee-Inspired Policy Studio Canvas**: Drag-and-drop policies across `Request`, `Response`, `Publish`, and `Subscribe` lanes with built-in Format Converters (`JSON ↔ XML`, `JOLT JSON-to-JSON`, `Protobuf/gRPC`, `Avro`, `Assign Content`, `Transform Headers`) and live payload testing.
- **Auto-Generated `.md` AI Agent Integration Guide**: Exports a ready-to-paste `INTEGRATION_GUIDE.md` containing gateway URLs, auth headers, rate limits, format conversion contracts, and `.env` snippets so backend teams or AI coding agents can integrate in minutes.

---

## Repository Structure

```text
.
├── .env.example                                  # Environment variable template (no real secrets)
├── .github/workflows/build-and-push.yml          # GitHub Actions CI/CD (builds Rust & FE containers on runner)
├── docker/
│   ├── Dockerfile.gateway                        # Multi-stage Rust Pingora production image
│   ├── Dockerfile.frontend                       # Multi-stage Vite + Nginx dashboard image (port 8300)
│   └── nginx.fe.conf                             # Nginx SPA routing & security headers for port 8300
├── gateway-rust/
│   ├── Cargo.toml                                # Pingora, Hyper, rustls-post-quantum, sqlx, redis, prometheus
│   ├── migrations/
│   │   ├── 001_init_aegisgate.sql                # Base multi-tenant schema (tenants, services, plans, oauth, audit)
│   │   └── 002_p0_p1_production_baseline.sql     # Phase P0 + P1 policies, revisions, revoked_tokens, snapshots
│   └── src/
│       ├── main.rs                               # Pingora server (:8080/:8443), :9090 admin/metrics, ArcSwap hot-reload
│       ├── proxy.rs                              # Request/response filter pipeline, rate limit, LB, mTLS, converters
│       ├── security.rs                           # Path guard, JWKS JWT, BI SNAP HMAC, UU PDP PII scrubber, RFC 9457
│       ├── resilience.rs                         # Circuit breaker, safe retry guard, LKG HMAC snapshot survival
│       └── storage.rs                            # Host PostgreSQL pool & Host Redis atomic Lua sliding window
└── src/                                          # React + TypeScript + Tailwind Control Plane Dashboard
    ├── components/                               # Policy Studio, OpenAPI Importer, Flow Diagram, Portal, P0/P1 UI
    ├── data/                                     # Gravitee policy catalog & seed tenant/service fixtures
    └── utils/                                    # OpenAPI parser, canvas generator, flow simulator, unit tests
```

---

## Local Dashboard Development

```bash
npm install
npm run dev
```

- Development preview runs on `http://localhost:3000`.
- Production Frontend container serves on **port `8300`**.

### Running Tests, Typecheck & Lint

```bash
# Run unit test suite (OpenAPI parser, converters, LB, rate limiter, P0/P1 hardening, flow simulator)
npx --yes tsx --test src/utils/gatewayEngine.test.ts

# TypeScript check
npm run lint

# Production frontend bundle
npm run build
```

---

## Production Deployment (Existing Host PostgreSQL & Host Redis — No `docker-compose`)

AegisGate is engineered to run as **separate Frontend and Rust Gateway Docker containers** connecting directly to your **existing Host PostgreSQL and Host Redis** services. Rust is compiled exclusively inside **GitHub Actions Runners** — never on your production server.

### Step 1: Apply SQL Migrations to Your Host PostgreSQL

```bash
psql "postgres://<DB_USER>:<DB_PASSWORD>@127.0.0.1:5432/aegisgate" -f gateway-rust/migrations/001_init_aegisgate.sql
psql "postgres://<DB_USER>:<DB_PASSWORD>@127.0.0.1:5432/aegisgate" -f gateway-rust/migrations/002_p0_p1_production_baseline.sql
```

### Step 2: Prepare Host Firewall & Bind Checklist (Linux)

Ensure your Host PostgreSQL and Host Redis accept connections from the Docker bridge subnet (e.g., `172.17.0.0/16`) without exposing ports publicly:

1. **PostgreSQL** (`postgresql.conf` & `pg_hba.conf`):
   - Set `listen_addresses = 'localhost,172.17.0.1'`
   - Add `hostssl aegisgate <DB_USER> 172.17.0.0/16 scram-sha-256` (or `host` if local non-TLS)
2. **Redis** (`redis.conf`):
   - Set `bind 127.0.0.1 172.17.0.1`
   - Keep `requirepass <STRONG_PASSWORD>` and `protected-mode yes`
3. **Firewall (`ufw`)**:
   - `sudo ufw allow in on docker0 to any port 5432 proto tcp`
   - `sudo ufw allow in on docker0 to any port 6379 proto tcp`

### Step 3: Create `/etc/aegisgate/gateway.env`

Copy `.env.example` and populate real secrets (keep `chmod 600 /etc/aegisgate/gateway.env`):

```env
DATABASE_URL="postgres://<DB_USER>:<DB_PASSWORD>@host.docker.internal:5432/aegisgate?sslmode=prefer"
PG_MAX_CONNECTIONS="20"
REDIS_URL="redis://:<REDIS_PASSWORD>@host.docker.internal:6379/0"
REDIS_KEY_PREFIX="aegis:rl"

AEGIS_ENV="prod"
AEGIS_LKG_SNAPSHOT_PATH="/var/lib/aegisgate/lkg-snapshot.json"
AEGIS_SNAPSHOT_SIGNING_SECRET="<32_BYTE_RANDOM_HEX>"
AEGIS_INTERNAL_IDENTITY_SECRET="<32_BYTE_RANDOM_HEX>"
AEGIS_TRUSTED_PROXY_CIDRS="127.0.0.1/32,10.0.0.0/8,172.16.0.0/12"

AEGIS_JWKS_URL="https://idp.yourdomain.com/.well-known/jwks.json"
AEGIS_JWT_ISSUER="https://idp.yourdomain.com"
AEGIS_JWT_AUDIENCE="aegisgate-apis"
AEGIS_HMAC_SNAP_SECRET="<B2B_HMAC_SECRET>"
RUST_LOG="info"
```

### Step 4: Run Standalone Containers (No `docker-compose`)

Pull the images built by GitHub Actions from GHCR (`ghcr.io/<org>/aegisgate-gateway` and `ghcr.io/<org>/aegisgate-frontend`):

```bash
# 1. Start Rust API Gateway Data Plane (HTTP :8080, PQC TLS :8443, Internal Admin :9090 bound to localhost only)
docker run -d \
  --name aegisgate-gateway \
  --restart unless-stopped \
  --add-host=host.docker.internal:host-gateway \
  --env-file /etc/aegisgate/gateway.env \
  -v /var/lib/aegisgate:/var/lib/aegisgate \
  -p 8080:8080 \
  -p 8443:8443 \
  -p 127.0.0.1:9090:9090 \
  ghcr.io/<your-org>/aegisgate-gateway:latest

# 2. Start Control Plane Dashboard & Developer Portal (Port 8300)
docker run -d \
  --name aegisgate-frontend \
  --restart unless-stopped \
  -p 8300:8300 \
  ghcr.io/<your-org>/aegisgate-frontend:latest
```

---

## CI/CD via GitHub Actions Runner

`.github/workflows/build-and-push.yml` compiles the Rust binary (`gateway-rust/`) and React Dashboard (`dist/`) on GitHub-hosted runners using Docker Buildx + GHA layer caching, then pushes separate container images to GitHub Container Registry (`ghcr.io`). Production servers only run `docker pull` and `docker run` with zero Rust toolchain footprint.

---

## Observability & Internal Admin Probes (`127.0.0.1:9090`)

Keep port `9090` bound strictly to `127.0.0.1` or your internal monitoring network:

| Endpoint | Purpose |
| --- | --- |
| `GET http://127.0.0.1:9090/livez` | Liveness probe (`200 OK` when Pingora runtime is responsive) |
| `GET http://127.0.0.1:9090/readyz` | Readiness probe (verifies Host PostgreSQL, Host Redis, and loaded config state) |
| `GET http://127.0.0.1:9090/metrics` | Prometheus metrics (`aegis_requests_total`, latency histograms, rate-limit 429s, circuit-breaker states) |
| `GET http://127.0.0.1:9090/config/version` | Active config revision checksum, last DB sync timestamp, and LKG snapshot status |

---

## End-to-End Integration Flow

1. **Register Backend via `openapi.json`**: Open **APIs → Import OpenAPI**, upload your backend `openapi.json` (or pick a Sample JSON), and immediately preview the **Animated Request Data Flow Diagram** for your endpoints.
2. **Customize Policy Studio Canvas**: Click **Deploy & Open Canvas** to fine-tune rate limits, format converters, authentication, and Phase P0/P1 hardening rules.
3. **Export `.md` Integration Guide**: Click **Export .md** inside Policy Studio or Developer Portal to download `INTEGRATION_GUIDE.md` for client teams or AI coding agents.
4. **Provision Client Credentials**: Issue an OAuth2 Client or API Key under **Applications** so consumer apps authenticate through AegisGate before reaching internal backends.
