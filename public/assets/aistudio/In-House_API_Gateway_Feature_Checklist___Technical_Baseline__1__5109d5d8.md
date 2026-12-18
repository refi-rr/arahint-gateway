# In-House API Gateway — Full Feature Checklist, Value Proposition & Technical Baseline (Non-AI)

> **Catatan Ruang Lingkup:** Dokumen ini merangkum seluruh kapabilitas **non-AI** dari API Gateway terkemuka (Kong, Gravitee, Apache APISIX, Tyk, Envoy Gateway, KrakenD, WSO2, Apigee, AWS/Azure APIM), audit *edge case* keamanan & operasional produksi (*Day-2 Ops*), hingga **Value Proposition** pembeda untuk pembangunan *in-house* API Gateway. Seluruh fitur AI/LLM Proxy, MCP, *token rate limiting*, *prompt guardrail*, dan *semantic cache* sengaja dikeluarkan.

---

## 1. Perbandingan Ringkas Lanskap API Gateway Terkemuka

| Gateway | Fondasi & Model Deployment | Kekuatan Utama Non-AI | Ekstensibilitas / Plugin | Catatan Arsitektur |
| :--- | :--- | :--- | :--- | :--- |
| **Kong Gateway** | Nginx/OpenResty; *Traditional*, *DB-less*, *Hybrid* (CP/DP + *incremental sync*) | Ekosistem plugin matang (auth, OAS validation, cache, LB, CB, Canary, jq) | Lua, Go, Python, JS | Banyak fitur enterprise (OIDC, mTLS, SAML, OPA, JSON Threat) berlisensi berbayar |
| **Gravitee** | Java (Vert.x); clustered, K8s Ingress & Gateway API | *Event-native* v4 (REST, SOAP, GraphQL, gRPC, WS, SSE, Kafka, MQTT 5.x) + *Federated APIM* | Policy Studio (50+), Shared Policy Groups | Unggul untuk *governance* lintas gateway & *Alert Engine* |
| **Apache APISIX** | OpenResty/Nginx (100% open source) | ~107 plugin non-AI, *hot-reload* tanpa restart, HTTP/3 QUIC, *delayed Redis sync* | Lua, Java, Python, Go, Wasm | Hierarki merge plugin eksplisit: `Consumer > Consumer Group > Route > Plugin Config > Service` |
| **Tyk** | Go (open source MPL 2.0) | *Reusable Policies*, *JWT Scope-to-Policy Mapping*, GraphQL federation | Go, JS, Python, Lua, gRPC | Kuat untuk paket akses berjenjang (*Free/Pro/Enterprise*) |
| **Envoy Gateway** | Envoy Data Plane + K8s Gateway API CP | *Rate limiting* berlapis (**Local** + **Global** Redis/RL service), CRD policy, xDS | Wasm (SHA-256 verified), gRPC ALS | Ringan untuk cloud-native/K8s tanpa beban portal/monetisasi |
| **KrakenD** | Go; *single binary* **stateless** (tanpa DB runtime) | **API Aggregation / BFF**, konversi SOAP/JSON/XML, *GitOps-ready* | Deklaratif OpenAPI & ekstensi | Throughput tinggi & *zero DB dependency* di jalur trafik |
| **WSO2 APIM** | Apache 2.0 (inti gateway, portal, publisher) | *Full-lifecycle*, **multi-gateway CP**, *spec governance*, monetisasi | Ekstensibilitas platform penuh | *Operational footprint* lebih berat |
| **Apigee / AWS / Azure APIM** | *Managed cloud / SaaS* | Monetisasi & analitik (Apigee), integrasi cloud native (AWS/Azure) | XML policy / C# expression | Risiko *vendor lock-in* & biaya per-request |

---

## 2. Katalog Lengkap Fitur Inti (8 Domain Utama)

### A. Arsitektur Inti & Manajemen Konfigurasi
- [ ] **Pemisahan Control Plane (CP) & Data Plane (DP):** CP mengelola registrasi API, kebijakan, konsumen, dan observabilitas; DP mengeksekusi trafik runtime secara cepat tanpa membebani DB konfigurasi.
- [ ] **Mode Deklaratif / DB-less & GitOps:** Seluruh *route*, *upstream*, dan *policy* didefinisikan via YAML/JSON/CRD dan divalidasi di CI/CD.
- [ ] **Hot-Reload & Incremental Sync:** Pembaruan konfigurasi tanpa *restart* proses dan pengiriman delta perubahan agar tidak memicu lonjakan beban di klaster DP.
- [ ] **Policy Scoping & Precedence:** Pengikatan kebijakan di banyak level (*Global, Service, Route, Consumer, Consumer Group*) dengan urutan prioritas konflik yang eksplisit (`Consumer > Consumer Group > Route > Plugin Config > Service`).

### B. Routing, Discovery & Multi-Protokol
- [ ] **Layer-7 Routing & Traffic Splitting:** Pencocokan host/path/header/query, *path rewriting*, *canary release* berbasis persentase, A/B routing, dan *shadow/mirror proxy*.
- [ ] **Load Balancing & Upstream Discovery:** Distribusi trafik dengan *active/passive health check* serta integrasi *service discovery* / Kubernetes Gateway API.
- [ ] **Multi-Protokol Sinkron:** REST/HTTP(1.1, HTTP/2, HTTP/3 QUIC), gRPC (`gRPC-Gateway` / `gRPC-Web`), GraphQL, SOAP, WebSocket (kontrol ukuran *frame* & heartbeat), dan SSE.
- [ ] **Event-Native & Protocol Mediation:** Jembatan sinkron ↔ asinkron (REST/gRPC ↔ Kafka, MQTT 5.x, WebSocket ↔ SSE).
- [ ] **Serverless Upstream Integration:** Proxy langsung ke AWS Lambda, Azure Functions, OpenWhisk, atau OpenFunction.

### C. Autentikasi, Otorisasi & Manajemen Identitas
- [ ] **Skema Autentikasi Standar:** API Key, Basic Auth, HMAC Auth (verifikasi *signature* payload), JWT validation, JWE Decrypt, dan Session Auth.
- [ ] **OAuth 2.0, OIDC & Federated IdP:** Authorization code flow, Token Introspection, Discovery/JWKS caching, SAML v2.0, LDAP/AD, CAS, dan Keycloak.
- [ ] **Standar Keamanan Token Modern (FAPI-ready):** **DPoP**, *certificate-bound access tokens* (mTLS), **JAR/JARM**, **PAR**, *Multi-IdP Token Exchange*, dan sesi OIDC di Redis.
- [ ] **Mutual TLS (mTLS) & Upstream Auth:** Autentikasi sertifikat klien, *TLS metadata headers*, dan *Upstream OAuth* (gateway mengambil token OAuth2 untuk memanggil layanan internal/vendor).
- [ ] **Otorisasi Granular & Policy-as-Code:** ACL berbasis Consumer/Group, **OPA** (*Open Policy Agent*), ReBAC (OpenFGA/AuthZen), dan *JWT Scope-to-Policy Mapping*.

### D. Keamanan & Perlindungan Ancaman (*Threat Protection*)
- [ ] **Kontrol Akses Jaringan & Klien:** IP allowlist/denylist, *User-Agent* & *Referer restriction*, CORS, serta *Bot Detection*.
- [ ] **Otomasi TLS & Sertifikat:** Integrasi ACME/Let's Encrypt dan dukungan TLS 1.3.
- [ ] **Validasi Kontrak & Anti-Payload Attack:** Validasi request/response terhadap **OpenAPI (OAS)**, *JSON Threat Protection* (batas ukuran/kedalaman), *Injection Protection* berbasis regex, batas maksimum *body size*, dan *data masking*.
- [ ] **Sanitasi Header Terverifikasi:** Menghapus header klaim sensitif dari klien sebelum menyuntikkan ulang nilai hasil verifikasi token agar tidak dapat di-*spoof*.

### E. Traffic Control & Resilience
- [ ] **Multi-Strategy Rate Limiting & Quota:** Pembatasan berbasis IP, API Key, Consumer, JWT claim (`sub`/`tenant_id`), atau kombinasi variabel dengan mode **Local** (in-memory node), **Distributed/Global** (Redis/Cluster/Sentinel), atau gabungan keduanya.
- [ ] **Optimasi Kuota Trafik Tinggi:** *Delayed synchronization* counter Redis, header standar (`X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`), serta fallback kuota terpisah untuk *anonymous consumer*.
- [ ] **GraphQL-Aware Rate Limit & Cache:** Pembatasan dan caching berbasis kompleksitas/query GraphQL.
- [ ] **Circuit Breaker, Retry & Fault Injection:** Memutus panggilan ke upstream yang gagal berulang dengan *exponential backoff*, *custom break response*, *retry* terkontrol, batas *concurrent calls*, dan *fault injection*.
- [ ] **Response Caching & Mocking:** Proxy cache in-memory atau Redis, serta *mocking* endpoint dari definisi OAS sebelum backend siap.

### F. Transformasi, Komposisi & BFF (*Backend for Frontend*)
- [ ] **Request / Response / Exit / Route Transformation:** Modifikasi header, query, path, body (regex, template, `jq`), dekompresi request, *custom error response*, dan konversi JSON ↔ Protobuf/XML/SOAP.
- [ ] **API Aggregation / Composition (BFF):** Memecah satu panggilan klien menjadi beberapa panggilan paralel ke backend, lalu menggabungkannya menjadi satu JSON terstruktur.
- [ ] **Request Callout & Workflow Engine:** Memanggil API pendukung di tengah siklus hidup request sebelum meneruskan ke upstream.

### G. Observabilitas, Logging & Alerting
- [ ] **Distributed Tracing & Correlation ID:** Pembuatan `request-id`/`Correlation ID` unik dan propagasi trace **W3C, B3/Zipkin, Jaeger, OpenTracing, Datadog, X-Ray, GCP Trace** ke OpenTelemetry (OTLP) atau SkyWalking.
- [ ] **Metrics & Analytics Bisnis:** Ekspos metrik Prometheus (latensi, error rate, payload size) dan analitik per-API, per-plan, dan per-consumer.
- [ ] **Buffered/Queued Logging & Backpressure:** Access log asinkron lewat *bounded queue* dengan batas *max pending entries* & *drop policy* agar backend log yang lambat tidak memicu OOM.
- [ ] **Alert Engine:** Notifikasi otomatis (email, Slack, webhook) saat melewati ambang batas latensi atau lonjakan 5xx/429.

### H. Governance, Lifecycle, Developer Portal & Monetisasi
- [ ] **API Lifecycle & Contract Governance:** *OpenAPI-first design*, *API scoring*, *spec linting* saat merge PR, manajemen versi & *deprecation*.
- [ ] **Developer Portal & Self-Service:** Katalog API, dokumentasi interaktif, registrasi aplikasi konsumen, *subscription workflow*, dan pantauan kuota mandiri.
- [ ] **Monetisasi & Tiered Plans:** Pengemasan paket kuota (*Free/Pro/Enterprise*), metering pemakaian per konsumen, dan integrasi billing.
- [ ] **Federated API Management:** Satu katalog & tata kelola untuk memantau API di banyak gateway berbeda.

---

## 3. Tambahan Wajib (*Gap Analysis*: Keamanan Lanjutan, Edge Cases & Day-2 Ops)

### 3.1 Hardening Protokol & Keamanan Payload Lanjutan
- [ ] **Normalisasi Path & Anti-Bypass Routing:** Kanonisasi URL (`..`, `//`, *trailing slash*, `%2f`) sebelum evaluasi ACL/route agar tidak terjadi perbedaan parsing antara gateway dan backend.
- [ ] **Proteksi HTTP Request Smuggling & Slowloris:** Validasi ketat bentrok `Content-Length` vs `Transfer-Encoding`, batas jumlah/ukuran header, serta *client body read timeout*.
- [ ] **Validasi XML/XXE & Multipart Upload:** Batas kedalaman node XML, blokir DTD/XXE, batas jumlah file/part `multipart/form-data`, dan pengecekan *magic bytes*/MIME type (dengan *override* batas ukuran body per route, misal 50MB khusus rute upload).
- [ ] **Proteksi Decompression Bomb:** Membatasi rasio dan ukuran hasil dekompresi (`gzip`/`br`) di memori.
- [ ] **Replay Attack Prevention & Idempotency Cache:** Validasi *timestamp window*, *nonce*, atau `Idempotency-Key` di Redis untuk mencegah transaksi/webhook duplikat (*idempotent replay*).
- [ ] **Validasi Origin / Referer per Tipe Konsumen:** Memisahkan aturan browser vs non-browser (web divalidasi `Origin`, mobile tidak) serta `Referer` untuk aset publik non-sensitif.
- [ ] **Lockdown Endpoint Dokumentasi & Diagnostik:** Penolakan otomatis di produksi untuk `/openapi.json`, `/swagger`, `/metrics`, dan `/debug`.
- [ ] **SSRF Protection pada Dynamic Upstream & Callout:** Blokir resolusi IP loopback, subnet privat internal, dan alamat *cloud metadata* (`169.254.169.254`).
- [ ] **GraphQL Hardening Tambahan:** *Depth limit*, batas alias/batch query, penonaktifan *introspection* di produksi, dan *Automatic Persisted Queries* (APQ) / allowlisting.
- [ ] **JWS / Payload-Level Signing & Integrasi WAF:** Verifikasi *detached* JWS/JWE dan integrasi WAF (mis. OWASP Core Rule Set).

### 3.2 Identitas, Trust Boundary & Multi-Tenant Lanjutan
- [ ] **Instant Token Revocation (Logout & Offboarding):** Daftar cabut cepat berbasis `jti`/`sub`/versi token di Redis agar token aktif bisa ditolak sebelum kedaluwarsa.
- [ ] **Anti-Spoofing Tenant Resolution:** Validasi kecocokan `tenant_id` dari header (`X-Tenant-ID`), subdomain, atau path terhadap klaim `tenant_id` di dalam JWT terverifikasi.
- [ ] **Signed Internal Identity Context (Gateway → Backend):** Menyuntikkan JWT/HMAC internal berumur pendek atau mTLS ke upstream untuk membuktikan trafik berasal dari gateway.
- [ ] **Lifecycle Kredensial Consumer & Multi-Window Quota:** Multi API key aktif untuk *zero-downtime rotation*, *expiry date*, *scope* per key, *IP binding*, dan kuota bertumpuk (*burst* per detik + kuota harian/bulanan).
- [ ] **Kebijakan Overage (Soft Limit vs Hard Block):** Opsi blokir keras (`429`) vs *soft limit* (tetap diteruskan dengan flag/header peringatan).
- [ ] **Per-Tenant Custom Domain & SNI Routing:** Pemetaan dinamis banyak domain klien ke sertifikat TLS masing-masing tanpa restart.

### 3.3 Kontrol Trafik, Jaringan & Edge Cases HTTP
- [ ] **Adaptive Concurrency, Bulkhead & Priority Load Shedding:** Batas request *in-flight* per upstream, antrean terbatas, dan pembuangan trafik prioritas rendah saat latensi melonjak.
- [ ] **Retry Budget & Idempotent Method Guard:** Retry otomatis hanya untuk metode idempoten (`GET`, `HEAD`, `OPTIONS`, atau `POST` dengan `Idempotency-Key`), *jittered backoff*, dan *retry budget* (anti *retry storm*).
- [ ] **Outlier Detection & Slow Start (Warm-Up):** Mengeluarkan sementara node upstream yang gagal berulang (*ejection*) dan menaikkan trafik bertahap saat node pulih.
- [ ] **Algoritma Load Balancing Lanjutan & Locality Awareness:** *Consistent Hashing / Ring Hash*, *P2C / EWMA*, *sticky session*, dan *zone-aware routing*.
- [ ] **Multi-Stage Timeouts & Context Cancellation:** Pemisahan `connect`, `send`, `read`, `idle keepalive`, dan *overall deadline* + propagasi *cancel* saat klien memutus koneksi.
- [ ] **HTTP Range, Zero-Copy Streaming & Kompresi:** Dukungan `Range`/`Content-Range`, *chunked transfer*, negosiasi `Accept-Encoding` (`gzip`, `br`, `zstd`), dan *pass-through streaming* tanpa buffering.
- [ ] **Redirect & Cookie Rewriting + Protokol Transport:** Rewrite header `Location` & atribut `Domain`/`Path` cookie, hapus *hop-by-hop headers*, dukungan **dual-stack IPv4/IPv6**, dan tuning HTTP/2 (*max concurrent streams*).
- [ ] **Maintenance Mode & Emergency Kill-Switch:** Saklar darurat per route, tenant, atau consumer (`503` + `Retry-After`) tanpa mengubah Load Balancer.

### 3.4 Secret Management, Privasi & Egress Control
- [ ] **Integrasi Vault/KMS & Rotasi Kunci Tanpa Downtime:** Pengambilan sertifikat TLS, secret HMAC, dan kredensial upstream dari Vault/KMS; dukungan multi-kunci via `kid` JWKS; enkripsi kredensial *at-rest*.
- [ ] **PII Scrubbing & Log Redaction Otomatis:** Penyensoran default pada `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, dan field sensitif sebelum ditulis ke log atau *trace span*.
- [ ] **Outbound Forward Proxy & Dedicated Egress IP:** Penerusan trafik ke pihak ketiga melalui *forward proxy* atau IP keluar (*egress NAT*) tetap untuk *IP whitelisting* mitra B2B.
- [ ] **Data Residency & Retention Policy:** Pengarahan trafik tenant ke Data Plane region terkait dan kebijakan retensi/penghapusan log otomatis.

### 3.5 Operasional Hari ke-2 (*Day-2 Ops*) & Resiliensi Control Plane
- [ ] **Autonomous Data Plane Survival:** DP tetap melayani trafik menggunakan *last-known-good snapshot* di disk/memori saat CP atau DB konfigurasi down.
- [ ] **Promosi Lingkungan, Dry-Run Diff & Rollback:** Ekspor/impor konfigurasi (*Dev → Staging → Prod*), substitusi variabel env, pratinjau *diff*, revisi *immutable*, dan rollback cepat `N-1`.
- [ ] **Approval Workflow (Maker-Checker) & Admin RBAC:** Isolasi *Workspace/Project*, SSO operator, dan jejak audit perubahan konfigurasi (*siapa, apa, sebelum/sesudah, kapan*).
- [ ] **Kontrol Kardinalitas Metrik Prometheus:** Wajib memakai *route template* (`/users/{id}`), bukan path mentah atau `user_id`, untuk mencegah *cardinality explosion*.
- [ ] **Probe Kesehatan Terpisah & Deteksi Config Drift:** Pemisahan `/livez` vs `/readyz` serta ekspos versi/hash konfigurasi aktif di tiap node DP.
- [ ] **Observabilitas Adaptif Saat Insiden:** *Dynamic log level* tanpa restart, *tail-based trace sampling* (fokus error 5xx/lambat), dan *debug trace* per-request khusus header admin.
- [ ] **Usage / Metering Export Idempoten:** Agregasi pemakaian per tenant/consumer/endpoint yang tahan duplikasi untuk *chargeback*, laporan SLA, atau penagihan.
- [ ] **Multi-Region / Multi-Cluster Control Plane:** Satu CP mengelola DP di zona jaringan terpisah (DMZ, internal, mitra B2B) + *connection draining* (`GOAWAY` HTTP/2 & `Connection: close`) saat *rolling upgrade*.

### 3.6 Developer Experience, Kontrak & Evolusi API
- [ ] **Format Error Seragam (RFC 9457 Problem Details):** Struktur JSON konsisten (`type`, `title`, `status`, `detail`, `instance`, `trace_id`) untuk seluruh error gateway.
- [ ] **Lifecycle & Deprecation Headers:** Penyuntikan otomatis `Deprecation` & `Sunset` (RFC 8594) serta routing versi (path/header/query).
- [ ] **Validasi Skema Bertahap (*Shadow vs Enforce*):** Mode `log-only` sebelum mengaktifkan penolakan keras (`400`/`422`).
- [ ] **Contract Registry & Deteksi Breaking Change:** Penyimpanan spec OpenAPI/AsyncAPI/Protobuf dengan deteksi *diff* di CI/CD.
- [ ] **Backwards-Compatibility Shaping:** Transformasi ringan untuk menjaga kompatibilitas aplikasi mobile versi lama.
- [ ] **Isolasi Panic Plugin & Config Test Harness:** Menangkap *panic*/exception di middleware agar satu plugin tidak menjatuhkan proses DP + *CLI validator* untuk menguji konfigurasi sebelum di-merge.

---

## 4. Rekomendasi Strategi: Bangun Sendiri vs Delegasikan

| Fitur | Posisi Rekomendasi | Alasan Teknis |
| :--- | :--- | :--- |
| Routing, AuthN/Sanitasi, Revocation Check, Rate Limit, Circuit Breaker, Timeout/Cancel, Observabilitas, Anti-Bypass Path | **Bangun di Inti Gateway** | Berada di jalur kritis (*hot path*) dan berdampak langsung pada keamanan, latensi, serta stabilitas. |
| DDoS L3/L4, Bot Management Berat, WAF Penuh (OWASP CRS) | **Delegasikan ke Edge/CDN/WAF** | Basis aturan ancaman berubah terus dan lebih efisien disaring sebelum menyentuh klaster aplikasi. |
| Manajemen Sertifikat Otomatis & TLS Termination Massal | **Delegasikan ke Ingress/LB/Cert-Manager** | Mengurangi kompleksitas kriptografi & rotasi sertifikat di dalam binary gateway. |
| Developer Portal Visual, Katalog API, Billing Engine | **Integrasikan Tool Khusus** (Backstage / Redoc / billing service) | Tidak berisiko di jalur runtime dan perubahan UX-nya sangat cepat. |
| Penerbitan Token / Login SSO / Manajemen User | **Delegasikan ke IdP** (Keycloak / Entra ID / Auth Service) | Gateway sebaiknya berperan sebagai *verifier/enforcer*, bukan *identity provider*. |
| Penyimpanan & Rotasi Secret | **Delegasikan ke Vault / KMS** | Gateway cukup mengambil secret secara dinamis ke memori sementara. |

---

## 5. Prioritas Pembangunan *In-House* (P0 MVP vs P1 vs P2)

### P0 — Core MVP (Wajib Hari Pertama)
- CP/DP terpisah (atau mode *file/GitOps declarative* dulu tanpa UI rumit).
- L7 routing, *path rewrite*, normalisasi path anti-bypass, *health check*, LB, timeout multi-tahap, *retry* aman.
- Auth: JWT (JWKS cache), API Key, HMAC (webhook), mTLS, & *instant revocation check* (Redis).
- *Header sanitization* & anti-spoofing `tenant_id`.
- CORS, IP Allow/Deny, *max body size limit* (override per route).
- Rate limit berlapis (**Local in-memory** + **Global Redis**) dengan kunci fleksibel (JWT `sub` / `tenant_id` / API key — bukan hanya IP) + flag *fail-open/fail-closed*.
- Circuit breaker dasar + format error JSON seragam (RFC 9457).
- Correlation/Request ID, Prometheus metrics (terkontrol kardinalitas), OpenTelemetry trace, *bounded async access log queue* dengan PII scrubbing.
- *Graceful shutdown* (`SIGTERM`) & *atomic hot-reload* konfigurasi (*lock-free snapshot*).

### P1 — Enterprise Ready (Saat Adopsi Lintas Tim)
- Control Plane API + RBAC admin + Maker-Checker + *audit trail* perubahan konfigurasi.
- Hierarki *Policy/Consumer Group* + *JWT Scope-to-Policy Mapping*.
- OIDC penuh (Redis session, introspection, DPoP, Token Exchange multi-IdP).
- Validasi OpenAPI (OAS) runtime (*shadow/enforce*) & *canary/traffic split*.
- Response caching, gRPC proxy, WebSocket frame/rate guard.
- *Request/Response Transformer* deklaratif & *API Aggregation* (BFF terbatas).
- *Alerting* anomali 5xx/429 & integrasi *Vault/KMS*.

### P2 — Differentiator / Evaluasi Buy vs Build
- *Event-native mediation* (REST ↔ Kafka/MQTT).
- *Developer Portal* visual & *Monetization/Billing engine*.
- *Federated API Management* lintas AWS/Kong/Apigee.
- *No-code Policy Studio* drag-and-drop & multi-language Wasm/gRPC plugin runner.

---

## 6. 6 Kontrak & *Guardrail* Teknis Wajib bagi Developer

1. **Deterministic Plugin Execution Pipeline:**
   `TLS/Handshake` → `Path Normalization & Anti-Smuggling` → `IP/Body-Limit/CORS` → `AuthN (JWT/Key/HMAC/mTLS/Revocation)` → `Header Sanitization & Tenant Check` → `AuthZ (ACL/Scope/OPA)` → `Rate Limit (Local → Global)` → `Validation/Transform` → `Cache Lookup` → `Upstream Proxy (Bulkhead/CB/Retry/Timeout)` → `Response Transform` → `Async Log (PII Scrubbed) & Metrics`
2. **Batas Memori *Buffering* & *Backpressure*:** Batasi *body buffering* secara eksplisit (misal default 64 MiB) dan sediakan *streaming pass-through* untuk file besar/SSE. Antrean logger harus memiliki *drop policy* saat sink lambat.
3. **Resilience Rate Limiter (*Fail-Open vs Fail-Closed*):** Sediakan flag per route saat Redis down: *fail-open* ke *local in-memory limiter* untuk trafik baca/tinggi, atau *fail-closed* (`503`) untuk rute kritikal (login/OTP/transaksi).
4. **Dukungan Multi-Tenant Sejak Hari Pertama:** Desain struktur `Route` dan `RateLimitKey` agar membaca dimensi `tenant_id`, `consumer_id`, dan `route_id` secara dinamis.
5. **Anti-Leak & Trust Proxy Boundary:** Jangan pernah membocorkan stack trace upstream ke klien. Baca `X-Forwarded-For`/`X-Real-IP` hanya dari *trusted proxy CIDR*.
6. **Validasi Konfigurasi Atomik & Rollback:** Validasi skema ketat (*reject unknown fields/plugins*, cek regex/CIDR/URL) sebelum mengaktifkan snapshot konfigurasi baru di DP.

---

## 7. Value Proposition & Strategi Diferensiasi (*Why Build In-House?*)

Membangun *in-house* API Gateway hanya layak secara bisnis jika tidak sekadar meniru Kong/APISIX, melainkan memecahkan **kelemahan struktural gateway komersial** (lisensi mahal, beban operasional tinggi, dan kurang cocok dengan regulasi/pola trafik lokal). Berikut **6 Pilar Value Proposition** yang bisa dijadikan keunggulan utama:

| Pilar Value Proposition | Kelemahan Gateway Generic (Kong / Gravitee / APISIX / Tyk) | Keunggulan *In-House* API Gateway Kita | Dampak Bisnis & Teknis |
| :--- | :--- | :--- | :--- |
| **1. Zero-Paywall Enterprise Security & Multi-Tenancy Native** | Fitur kritikal (mTLS, OIDC, OPA, Canary, JSON Threat, Multi-Workspace) sering dikunci di edisi Enterprise berbayar per-node/per-API. | Seluruh fitur keamanan enterprise, isolasi `tenant_id` + `legal_entity_id` anti-spoofing, serta *per-tenant kill-switch* built-in di inti runtime tanpa biaya lisensi tambahan. | **TCO jauh lebih rendah** saat skala trafik & jumlah tenant B2B/SaaS tumbuh eksponensial. |
| **2. Compliance-by-Design (UU PDP, OJK/BI & SNAP Ready)** | Gateway global tidak menyediakan dukungan bawaan untuk regulasi lokal; tim harus merakit plugin kustom sendiri. | • **UU PDP Native:** Auto PII scrubbing (NIK, NPWP, rekening, token) di log/trace + *data residency routing*.<br>• **BI SNAP / Open Banking Ready:** Validator *signature* asimetris/simetris (RSA-SHA256 / HMAC-SHA512), *timestamp window*, & *idempotency/replay guard* bawaan.<br>• **Maker-Checker (Four-Eyes)** & *immutable audit trail* di Control Plane (selaras POJK 12/2024). | **Siap audit sejak hari pertama** untuk sektor finansial, perbankan, BUMN, dan enterprise Indonesia. |
| **3. Ultra-Low Footprint & Autonomous Edge Survival** | Berbasis JVM (Gravitee/WSO2) boros RAM; berbasis Nginx/Lua (Kong/APISIX) punya kurva belajar LuaJIT dan *debugging* yang rumit. | *Single binary* (Rust/Go), *memory-safe*, *lock-free hot-reload*, latensi sub-milidetik, serta **Autonomous Survival** (DP tetap melayani 100% trafik dari *signed local snapshot* meski Control Plane/DB mati). | **Sangat hemat biaya cloud/VM** dan siap untuk *on-premise*, *hybrid*, hingga lingkungan *air-gapped*. |
| **4. Business-Aware & NAT-Safe Traffic Control** | Rate limiter bawaan sering bertumpu pada IP, sehingga ribuan pengguna kantor/pabrik di balik 1 IP NAT saling memblokir (*false positive*). | Rate limiting berbasis konteks identitas (`JWT sub` + `tenant_id` + `client_source`), *adaptive concurrency*, serta kebijakan **Fail-Open vs Fail-Closed per rute** (rute baca/absensi *fail-open*, rute finansial/login *fail-closed*). | **Zero false-positive** pada lonjakan trafik nyata (*burst clock-in*, *flash sale*, *payroll*). |
| **5. Fast-Path Pre-Auth Risk & Anti-Abuse Shield** | Gateway biasanya pasif dan hanya meneruskan trafik tanpa konteks risiko ke backend/FDS. | Berperan sebagai *perisai lapis pertama* sebelum core service: *instant token revocation* (logout/offboarding langsung putus), *anti-probing error obfuscation* (RFC 9457), *idempotent replay cache*, dan pengayaan sinyal risiko ringan (IP/Origin/Device mismatch) ke backend/FDS. | **Mengurangi beban backend & mencegah celah probing/ATO** sebelum menyentuh database inti. |
| **6. Zero-Drama Day-2 Ops (Shadow Mode & Drift-Free)** | Perubahan konfigurasi sering memicu insiden produksi atau *config drift* antar node. | *Schema-validated GitOps* + **Dry-Run Diff** + **1-Click Rollback** + **Shadow Mode** (uji validasi OAS/rule baru tanpa memblokir trafik asli) + deteksi *config drift* otomatis antar node DP. | **Kecepatan rilis tinggi** dengan risiko *downtime* mendekati nol. |

### Ringkasan Positioning Statement (Untuk Stakeholder / Manajemen)
> *"In-House API Gateway ini bukan sekadar reverse proxy pengganti Kong/APISIX, melainkan **Sovereign, Compliance-First, & Multi-Tenant Native API Gateway**—ringan dalam satu binary, bebas biaya lisensi fitur enterprise, tahan gangguan Control Plane, anti-blokir NAT, dan siap audit regulasi Indonesia (UU PDP, OJK/BI, SNAP) sejak hari pertama."*