# Security Audit Report — Arahint Gateway (AegisGate)

| Field | Nilai |
| --- | --- |
| Tanggal | 24 Desember 2026 |
| Cakupan | `server.ts` (Control Plane), `gateway-rust/src/*` (Data Plane), `src/` (Frontend), `firestore.rules`, `docker/`, `.github/workflows/` |
| Metode | Review kode statis manual (OWASP Top 10, secret handling, arsitektur trust boundary) |
| Ringkasan | **2 Critical · 6 High · 15 Medium · 7 Low** |

> Catatan: audit ini berbasis pembacaan kode, bukan pengujian dinamis/penetration test. Lakukan verifikasi ulang setelah patch.

---

## Ringkasan Eksekutif

Temuan paling kritis berasal dari dua area:

1. **Bootstrap admin tanpa autentikasi sah** (Control Plane & Firestore) — pada deployment baru, penyerang yang bisa mendaftar akun Firebase Email/Password otomatis menjadi admin pertama.
2. **Verifikasi Apple App Attest tidak memverifikasi signature** — header attestation iOS bisa dipalsukan sepenuhnya, sehingga mode `enforce` tidak memberi jaminan keamanan.

Pada Data Plane, kelemahan utama ada di **penentuan client IP** (hardcoded loopback → X-Forwarded-For spoofable), **HMAC-SNAP yang tidak menandatangani query/body dan timestamp opsional**, **isolasi tenant JWT yang bisa dilewati**, serta **default `oauth_required=false`** untuk service baru.

---

## 🔴 CRITICAL

### C-1. Admin takeover lewat bootstrap "first password user wins"

- **Lokasi:** `server.ts:530-549`, `firestore.rules` (`system/bootstrap`, `admins/{userId}`), `src/lib/firebase.ts:176-235`
- **Komponen:** Control Plane API + Firestore Rules
- **Deskripsi:**
  Jika tabel `control_plane_admins` kosong, setiap user yang sign-in dengan provider `password` otomatis di-insert sebagai admin (`count === 0` → `INSERT ... isRegisteredAdmin = true`). Pendaftaran akun Email/Password di Firebase bisa dipanggil publik memakai `apiKey` web yang ada di `firebase-applet-config.json` (memang bukan rahasia). Aturan Firestore `system/bootstrap` punya pola serupa: user password pertama yang membuat dokumen bootstrap + record `admins/{uid}` menjadi admin.
- **Dampak:** Pada instalasi baru / setelah reset DB, penyerang dapat mendaftar akun → sign-in → memanggil endpoint `requireAuth` → mendapat hak admin penuh (kelola tenant, service, OAuth client, API key, audit).
- **Bukti kode:**
  ```ts
  // server.ts:537-549
  if (count === 0) {
    // Atomically bind the first password-authenticated Firebase Admin UID
    await client.query(`INSERT INTO control_plane_admins ...`);
    isRegisteredAdmin = true;
  }
  ```
- **Rekomendasi:**
  - Nonaktifkan public signup di Firebase Auth, atau wajibkan `email_verified` + allowlist domain/email.
  - Seed admin dari migrasi/env (`ADMIN_BOOTSTRAP_EMAIL`) dan hapus auto-bootstrap.
  - Perbaiki rule Firestore agar bootstrap hanya boleh untuk UID/email yang di-seed.

---

### C-2. Verifikasi Apple App Attest bisa dipalsukan total

- **Lokasi:** `gateway-rust/src/security.rs:567-630`, pemakaian di `proxy.rs:958-989`
- **Komponen:** Rust Data Plane (`MobileAttestationVerifier`)
- **Deskripsi:**
  `verify_ios_app_attest` hanya memeriksa panjang `key_id`/challenge (≥16), mencocokkan `sha256(TeamID.BundleID)` di 32 byte pertama, dan membaca counter dari byte 33..37. **Signature COSE/CBOR assertion tidak diverifikasi**, public key tidak di-resolve dari attestation object, dan `clientDataHash`/challenge tidak diikat ke signature. Penyerang cukup memanggil `GET /_aegis/attestation/challenge` (tanpa auth), menyusun blob base64 dengan prefix hash yang dihitung sendiri, lalu mengirim header `X-Apple-App-Attest-*` → lolos walau `mobile_attestation_mode=enforce`.
- **Dampak:** Kontrol anti-bot/anti-tamper untuk aplikasi iOS tidak berfungsi; siapa pun bisa memalsukan klaim "attested".
- **Rekomendasi:**
  - Implementasikan verifikasi penuh: attestation key registration, verifikasi COSE signature assertion dengan public key tersimpan, cek `rpIdHash`, `signCount` monotonik, dan `clientDataHash = sha256(challenge)`.
  - Sementara itu blok/tolak mode `enforce` untuk iOS sampai verifikasi lengkap tersedia.

---

## 🟠 HIGH

### H-1. IP allowlist/denylist & rate-limit `client_ip` bisa di-spoof

- **Lokasi:** `gateway-rust/src/proxy.rs:798`, `gateway-rust/src/security.rs:109-122`, `docker/nginx.fe.conf:25`
- **Deskripsi:** `let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);` di-hardcode, dan `127.0.0.1/32` termasuk `AEGIS_TRUSTED_PROXY_CIDRS` default. Akibatnya setiap request dianggap berasal dari trusted proxy dan `X-Forwarded-For` dari klien dipakai apa adanya. Nginx FE juga memakai `$proxy_add_x_forwarded_for` (meneruskan XFF kiriman klien).
- **Dampak:** Bypass IP allowlist/denylist; rotasi XFF untuk menghindari rate limit berbasis `client_ip`.
- **Rekomendasi:** Ambil peer IP asli dari Pingora (`session.downstream_session` / `SocketAddr`), percayai XFF hanya jika peer asli ∈ trusted CIDR. Di edge: `proxy_set_header X-Forwarded-For $remote_addr;`.

### H-2. Isolasi tenant JWT bisa dilewati jika klaim `tenant_id` absen

- **Lokasi:** `gateway-rust/src/security.rs:344-354`
- **Deskripsi:** `enforce_tenant_anti_spoofing` hanya membandingkan tenant jika klaim `tenant_id` ada (`if let Some`). Token dari IdP/JWKS eksternal tanpa `tenant_id` namun dengan `scope` yang cukup dapat mengakses route tenant mana pun.
- **Dampak:** Cross-tenant access pada route yang mengandalkan JWT.
- **Rekomendasi:** Untuk `oauth_required=true`, wajibkan klaim `tenant_id` (tolak jika `None`) atau tambahkan mode strict per route.

### H-3. HMAC-SNAP tidak menandatangani query/body, timestamp opsional, replay bebas

- **Lokasi:** `gateway-rust/src/proxy.rs:910-940`, `gateway-rust/src/security.rs:202-214`
- **Deskripsi:** `string_to_sign = "{method}:{path}:{ts}"` — query string dan body tidak ikut ditandatangani. Jika klien tidak mengirim `X-Timestamp`, `ts = None` sehingga pengecekan jendela waktu dilewati total. Tidak ada penyimpanan nonce untuk anti-replay.
- **Dampak:** Integritas parameter request bisa diubah tanpa merusak signature; replay request dalam window (atau selamanya bila tanpa timestamp).
- **Rekomendasi:** Tanda tangani `method\nnormalized_path\nquery\nsha256(body)\nts`; wajibkan `X-Timestamp`; simpan `(sig, ts)` di Redis dengan `SET NX EX window`.

### H-4. Service baru default TANPA autentikasi

- **Lokasi:** `server.ts:1117`
- **Deskripsi:** `oauth_required: patch.oauthRequired ?? false` — `POST /api/services` (termasuk import OpenAPI) membuat route tanpa autentikasi kecuali klien eksplisit mengirim `oauthRequired: true`. Ini bertentangan dengan default kolom DB (`TRUE`).
- **Dampak:** Fail-open; route baru terekspos publik tanpa auth.
- **Rekomendasi:** Ubah default menjadi `true`.

### H-5. Revocation token fail-open saat Redis down

- **Lokasi:** `gateway-rust/src/storage.rs:252-264`
- **Deskripsi:** `is_token_revoked` mengembalikan `false` bila Redis tidak tersedia/error.
- **Dampak:** Token yang sudah di-revoke kembali diterima selama gangguan Redis.
- **Rekomendasi:** Bedakan "Redis tidak ada" vs "tidak ada key"; untuk route `fail_closed` (atau global) tolak `401/503` saat store tidak tersedia.

### H-6. `/api/portal/execute` bisa dipakai user read-only sebagai proxy server-side

- **Lokasi:** `server.ts:1978-2085`
- **Deskripsi:** Hanya `requireAuth`, bukan `requireAdmin`. User Google SSO readonly dapat memanggil endpoint dengan method/path/header bebas (termasuk `Authorization`, `X-Api-Key`) yang dieksekusi dari dalam container FE, lalu mengembalikan body + seluruh header upstream.
- **Dampak:** Eskalasi hak read-only, penyalahgunaan kredensial, request berasal dari posisi jaringan internal.
- **Rekomendasi:** Batasi ke `requireAdmin`, atau readonly hanya `GET` pada service yang diizinkan, dan jangan teruskan `Authorization` dari body untuk readonly.

---

## 🟡 MEDIUM

| ID | Temuan | Lokasi | Rekomendasi |
| --- | --- | --- | --- |
| M-1 | `Validation::new(header.alg)` memakai alg dari token tanpa allowlist; `validate_aud=false` bila audience tidak di-set | `security.rs:304-337` | Tetapkan allowlist alg (RS256/ES256 + HS256 hanya bila secret diset) dan wajibkan `aud` di produksi |
| M-2 | CORS: `allow_origins` kosong + `allow_credentials=true` → memantulkan Origin apa pun | `policy_engine.rs:133-139` | Jika `allow_credentials` dan origins kosong → return `None` |
| M-3 | Rate limit `INCR` lalu `EXPIRE` terpisah (non-atomik; EXPIRE gagal → key abadi) & fixed window, bukan sliding Lua seperti klaim README | `storage.rs:240-249` | Gunakan Lua atomik atau `SET NX EX` + `INCR`; selaraskan dokumentasi |
| M-4 | Bucket `api_key` memakai 8 karakter pertama key (`ag_key_X`) → semua key berbagi bucket | `proxy.rs:873, 1077` | Gunakan hash penuh key (`sha256`) sebagai bucket id |
| M-5 | Cache key hanya `tenant:path` (tanpa query & identitas user); `set_cached_response` tidak pernah dipanggil (fitur mati, laten cross-user leak bila diaktifkan) | `proxy.rs:1122-1135`, `storage.rs:323-336` | Sertakan sub/scope + query di key; implementasikan penyimpanan atau hapus fitur |
| M-6 | Endpoint challenge attestation unauthenticated tanpa rate limit → flooding key Redis | `proxy.rs:433-451` | Rate limit per IP dan batasi penerbitan nonce |
| M-7 | Route matching `starts_with` tanpa batas segmen; path yang diteruskan ke upstream masih path mentah | `proxy.rs:329, 1260-1271` | Cocokkan `path == prefix \|\| starts_with(prefix + "/")`; teruskan path ternormalisasi |
| M-8 | Admin server `:9090` bind `0.0.0.0`, tanpa auth, ikut jaringan `aegisgate-net`/`proxy-net`; `/metrics` membocorkan nama tenant/route | `main.rs:77-134`, `docker-compose.yml` | Bind `127.0.0.1` atau pasang bearer token; keluarkan dari `proxy-net` |
| M-9 | `/api/oauth/token` & `/api/system/mode` tanpa rate limit; `/api/system/mode` membocorkan hint error PG, `environment`, URL internal | `server.ts:755-767, 1465` | Rate limit (Redis/express-rate-limit), hapus `postgresHint` & URL internal dari respons publik |
| M-10 | SSRF ke internal/metadata via `upstreamBaseUrl` tanpa validasi host; `is_safe_callout_ip` tidak dipakai | `server.ts:1044`, `controlPlanePayload.ts:319`, `security.rs:125` | Tolak host di CIDR privat/loopback/link-local kecuali allowlist eksplisit |
| M-11 | Audit event bisa dipalsukan admin via `POST /api/audit-events` (event/category/detail bebas) | `server.ts:2125-2136` | Hapus endpoint; audit hanya di-generate server |
| M-12 | Nginx FE tanpa CSP/HSTS/Permissions-Policy | `docker/nginx.fe.conf:7-10` | Tambah CSP ketat, HSTS di edge TLS, `Permissions-Policy` |
| M-13 | CI: `StrictHostKeyChecking=no` (MITM deploy), action/image unpinned (`semgrep-action@v1`, `appleboy/ssh-action@v1.2.0`, `trivy:latest`, `gitleaks:latest`), gitleaks warn-only | `.github/workflows/build-and-push.yml:48,78,100,296,357,383,451` | Pin by SHA digest, gunakan `known_hosts`, jadikan gitleaks blocking |
| M-14 | `resolveServerRole` mengabaikan `emailVerified` untuk admin password | `controlPlanePayload.ts:372-384` | Wajibkan `email_verified` untuk password admin |
| M-15 | Idempotency key di-scope per tenant saja, bukan per sub | `proxy.rs:1027` | Sertakan `verified_sub` di key Redis |

---

## 🔵 LOW

| ID | Temuan | Lokasi | Rekomendasi |
| --- | --- | --- | --- |
| L-1 | `x-request-id` dari klien diterima ≤64 char tanpa validasi charset → spoof korelasi log; ikut ditandatangani di `sign_internal_identity_context` dengan delimiter `:` (ambigu) | `proxy.rs:397-401`, `security.rs:238-246` | Validasi `^[A-Za-z0-9-]{1,64}$` atau generate sendiri |
| L-2 | PII scrubbing hanya di `detail_scrubbed`; `path` dan `upstream` masuk log mentah | `proxy.rs:1533-1549` | Scrub path sebelum enqueue log |
| L-3 | `X-Forwarded-For` / `Forwarded` klien diteruskan ke upstream tanpa dibersihkan | `proxy.rs:1234-1258` | Hapus/override XFF saat meneruskan ke upstream |
| L-4 | OAuth secret disimpan sebagai SHA-256 salted single-round (hash cepat) | `realRuntimeHelpers.ts:14-28` | Untuk 160-bit random sudah aman, namun sebaiknya HMAC pepper/Argon2 |
| L-5 | `firebase-applet-config.json` berisi `apiKey` Firebase (publik) yang membuka jalur signup | `firebase-applet-config.json` | Gabungkan perbaikan dengan C-1 (nonaktifkan signup publik) |
| L-6 | README mengklaim "Lua sliding-window", "response cache", "safe retry" yang tidak sesuai implementasi (retry hanya header `X-Aegis-Retry-Safe`) | `README.md`, `proxy.rs`, `storage.rs` | Selaraskan dokumentasi dengan implementasi |
| L-7 | `gateway_security_policies.redis_fail_mode` default `fail_open` | `migrations/002_*.sql` | Pertimbangkan `fail_closed` untuk route sensitif |

---

## ✅ Kontrol yang Sudah Baik

- SQL di `server.ts` seluruhnya parameterized (tidak ditemukan SQLi).
- Tidak ada `dangerouslySetInnerHTML` / `eval` / `new Function` di frontend.
- Stripping header spoofable (`X-Aegis-*`, `X-Tenant-Id`, `X-Client-Cert-*`, `X-Aegis-Proxy-Secret`) sebelum re-inject identity terverifikasi (`proxy.rs:1240-1256`).
- Perbandingan HMAC & OAuth secret constant-time (`subtle`, `timingSafeEqual`); API key & secret tidak disimpan plaintext (SHA-256 digest).
- Firestore rules default-deny dengan validasi shape ketat.
- Dockerfile non-root (UID 65532 / `node`), npm/tar dihapus dari image FE, `server_tokens off`, `x-powered-by` off.
- Normalisasi path menolak `..`, `%2e`, `%2f`, `%5c`, backslash, dan konflik `Content-Length` + `Transfer-Encoding`.
- LKG snapshot diverifikasi HMAC-SHA256; error menggunakan RFC 9457 tanpa stack trace.

---

## Rencana Tindak Lanjut (Prioritas)

| Urutan | Item | Estimasi Dampak |
| --- | --- | --- |
| 1 | C-1 (bootstrap admin) | Menghentikan takeover total Control Plane |
| 2 | C-2 (iOS App Attest) | Memulihkan integritas kontrol attestation iOS |
| 3 | H-1 (client IP spoofing) | Memulihkan IP allowlist/denylist & rate limit per IP |
| 4 | H-4 (`oauthRequired` default) | Mencegah route baru terekspos tanpa auth |
| 5 | H-3 (HMAC-SNAP) | Integritas & anti-replay webhook B2B |
| 6 | H-2 (tenant claim) | Isolasi multi-tenant |
| 7 | H-5 (revocation fail-open) | Enforcement revocation saat Redis gangguan |
| 8 | H-6 (`/api/portal/execute`) | Pembatasan user read-only |
| 9 | Batch Medium (M-1 … M-15) | Hardening menyeluruh |
| 10 | Batch Low (L-1 … L-7) | Kebersihan & keselarasan dokumentasi |

---

*Dokumen ini dibuat otomatis berdasarkan audit kode statis. Verifikasi ulang setelah setiap perubahan kode dan jalankan ulang scanner (Semgrep, Trivy, Gitleaks) di CI.*

---

## Status Perbaikan (24 Desember 2026)

> Catatan verifikasi: `npx tsc --noEmit` ✅ dan 40 unit test (`npx tsx --test src/utils/*.test.ts`) ✅ lulus.
> Toolchain Rust (`cargo`/`rustc`) tidak tersedia di lingkungan ini sehingga `cargo check` belum dijalankan —
> perubahan Rust sudah direview manual (tipe, import, lifetime, API Pingora 0.8). Jalankan `cargo check` + `cargo test`
> di mesin/CI sebelum rilis.

| ID | Status | Ringkasan Perubahan |
| --- | --- | --- |
| C-1 | ⏭️ DIKECUALIKAN | Sesuai permintaan — logika bootstrap admin tidak diubah. |
| C-2 | ✅ FIXED | `gateway-rust/src/security.rs`: `verify_ios_app_attest` sekarang **fail-closed** — assertion ditolak dengan error eksplisit sampai verifikasi signature COSE/CBOR penuh tersedia. |
| H-1 | ✅ FIXED | `proxy.rs`: `peer_ip` diambil dari `session.client_addr()` (bukan `127.0.0.1` hardcoded); `resolve_client_ip` menelusuri XFF dari kanan (lewati trusted proxy); `docker/nginx.fe.conf`: `X-Forwarded-For $remote_addr` (overwrite, bukan append). |
| H-2 | ✅ FIXED | `security.rs`: `enforce_tenant_anti_spoofing` menolak token tanpa klaim `tenant_id`. |
| H-3 | ✅ FIXED | `proxy.rs` + `storage.rs`: string-to-sign = `method\npath\nquery\nbody_sha256\ntimestamp` (header `X-Body-SHA256`), `X-Timestamp` wajib, digest body diverifikasi di `request_body_filter`, replay guard Redis `SET NX EX` (`claim_hmac_replay`). |
| H-4 | ✅ FIXED | `server.ts`: default `oauthRequired` menjadi `true`. |
| H-5 | ✅ FIXED | `storage.rs` + `proxy.rs`: `is_token_revoked` mengembalikan `Option<bool>`; error Redis → `503` fail-closed. |
| H-6 | ✅ FIXED | `server.ts`: `/api/portal/execute` kini `requireAdmin`. |
| M-1 | ✅ FIXED | `security.rs`: allowlist algoritma JWT (RS/ES/PS + HS256 hanya bila secret diset), `validate_nbf` aktif. |
| M-2 | ✅ FIXED | `policy_engine.rs`: `allow_origins` kosong + `allow_credentials` → `None` (tidak memantulkan Origin). |
| M-3 | ✅ FIXED | `storage.rs`: INCR + EXPIRE atomik via Lua (TTL dijamin ada). |
| M-4 | ✅ FIXED | `proxy.rs`: identitas/bucket API key memakai SHA-256 penuh. |
| M-5 | ✅ FIXED | `proxy.rs`: lookup cache respons (key `tenant:path`) dihapus; method storage diberi `#[allow(dead_code)]`. |
| M-6 | ✅ FIXED | `proxy.rs`: rate limit per IP pada `/_aegis/attestation/challenge`. |
| M-7 | ✅ FIXED | `proxy.rs`: route matching pada batas segmen path; path ternormalisasi yang diteruskan ke upstream. |
| M-8 | ✅ FIXED | `main.rs`: token bearer `AEGIS_ADMIN_TOKEN` untuk semua endpoint admin (`401` bila tidak cocok, constant-time), warning bila token kosong; `server.ts` mengirim token saat scraping; `.env.example` ditambah. |
| M-9 | ✅ FIXED | `server.ts`: rate limit in-memory untuk `/api/oauth/token` dan `/api/system/mode`; `postgresHint` dihapus dari respons publik. |
| M-10 | ✅ FIXED | `controlPlanePayload.ts`: `isBlockedUpstreamHost` menolak loopback/private/link-local/CGNAT/metadata/ULA (opt-in `AEGIS_ALLOW_PRIVATE_UPSTREAMS=true`); `security.rs`: `is_safe_callout_ip` kini blokir ULA/link-local/multicast/IPv4-mapped. |
| M-11 | ✅ FIXED | `server.ts`: event audit dari klien dinamespace `UI_*` dengan kategori `UI_AUDIT` (tidak bisa memalsukan event SECURITY/PROXY). |
| M-12 | ✅ FIXED | `server.ts` + `docker/nginx.fe.conf`: CSP, HSTS, Permissions-Policy, X-Frame-Options. |
| M-13 | ✅ FIXED | Workflow: `StrictHostKeyChecking=yes` + `ssh-keyscan` known_hosts, Gitleaks kini **blocking** (`--exit-code 1`), semua action dipin ke commit SHA (`checkout`, `upload-artifact`, `semgrep-action`, `ssh-action`, `pqc-scan`) dan image `gitleaks:v8.30.1@sha256:…`, `trivy:0.77.0@sha256:…`. |
| M-14 | ✅ FIXED | `controlPlanePayload.ts`: admin password wajib `emailVerified === true` (+ test baru). |
| M-15 | ✅ FIXED | `proxy.rs`: idempotency key di-scope `verified_sub`. |
| L-1 | ✅ FIXED | `proxy.rs`: validasi charset `x-request-id` (`[A-Za-z0-9._-]{1,64}`). |
| L-2 | ✅ FIXED | `proxy.rs`: `path` & `detail_scrubbed` di-scrub `scrub_pii`. |
| L-3 | ✅ FIXED | `proxy.rs`: `Forwarded`/`X-Forwarded-For`/`X-Real-IP` klien dihapus, diisi ulang dari `client_ip` terverifikasi. |
| L-4 | ✅ DOCUMENTED | `realRuntimeHelpers.ts`: catatan bahwa salted SHA-256 hanya cocok untuk secret acak 160-bit (bukan password KDF). |
| L-5 | ✅ DOCUMENTED | Digabung dengan C-1: nonaktifkan public signup Firebase & batasi API key (di luar cakupan patch ini). |
| L-6 | ✅ FIXED | `README.md`: klaim diselaraskan (HMAC canonical string, App Attest fail-closed, rate limit fixed-window Lua, PII scrub, retry hint). |
| L-7 | ✅ DOCUMENTED | `migrations/002_*.sql`: komentar bahwa `fail_closed` direkomendasikan untuk route pembayaran/core. |

### File yang Diubah
- `gateway-rust/src/security.rs`, `gateway-rust/src/proxy.rs`, `gateway-rust/src/storage.rs`, `gateway-rust/src/policy_engine.rs`, `gateway-rust/src/main.rs`
- `gateway-rust/migrations/002_p0_p1_production_baseline.sql`
- `server.ts`, `src/utils/controlPlanePayload.ts`, `src/utils/controlPlanePayload.test.ts`, `src/utils/realRuntimeHelpers.ts`
- `docker/nginx.fe.conf`, `.github/workflows/build-and-push.yml`, `.env.example`, `README.md`

### Catatan Operasional
- Set `AEGIS_ADMIN_TOKEN` (sama di FE & BE) agar `/metrics` dan `/config/version` di `:9090` tetap bisa diakses Control Plane.
- Route `hmac_snap_enabled` sekarang membutuhkan `X-Timestamp` dan `X-Body-SHA256` (SHA-256 hex body, kosong untuk request tanpa body) yang ikut ditandatangani.
- Route iOS App Attest akan selalu ditolak sampai verifikasi signature diimplementasikan.

---

## Audit CI/CD — Guard: Build Tidak di Server (24 Desember 2026)

**Verifikasi best practice: `docker build` hanya di GitHub Runner, server RHEL hanya `docker load` + `docker compose up`.**

| Item | Status | Bukti / Perubahan |
| --- | --- | --- |
| Build image hanya di runner | ✅ VERIFIED | `docker build` untuk BE & FE berada di job `stage-4-5-build-scan-ship` (`runs-on: ubuntu-latest`). |
| Server dilarang build & pull | ✅ VERIFIED | Step deploy & rollback memakai `docker compose up -d --no-build --pull never --remove-orphans --wait`. |
| `docker-compose.yml` bebas key `build:` | ✅ VERIFIED | Tidak ada key `build:` pada service `aegisgate-gateway` maupun `aegisgate-fe`. |
| Transport image tanpa build di host | ✅ VERIFIED | Ship step: `docker save \| gzip \| ssh` → `docker load -i` di RHEL. |
| Guard otomatis di pipeline | ✅ ADDED | Step baru `Guard: no image build or pull on production server` (setelah "Verify Dockerfile paths"): gagal jika `docker-compose.yml` memuat `build:`, atau ada perintah `compose up` di workflow tanpa `--no-build` / `--pull never`. |
| Pre-check image sebelum deploy | ✅ ADDED | Stage 6 (`Compose Up & Auto-Rollback`): `docker image inspect` untuk `BE_IMAGE` & `FE_IMAGE`; deploy dibatalkan dengan pesan jelas jika image belum di-load. |
| Dokumentasi operator | ✅ FIXED | `README.md`: perintah manual deploy diselaraskan menjadi `docker compose up -d --no-build --pull never`; narasi CI/CD dikoreksi (ship via SSH + `docker load`, bukan push/pull GHCR). |

### File yang Diubah
- `.github/workflows/build-and-push.yml` (guard step + pre-check image stage 6)
- `README.md` (perintah deploy manual + narasi CI/CD)

---

## Triage Gitleaks — Secret Scan Blocking (24 Desember 2026)

Gitleaks (`--exit-code 1`) awalnya gagal dengan 6 temuan di history. Triage per temuan:

| # | Rule | File:Line | Temuan | Verdict | Dasar |
| --- | --- | --- | --- | --- | --- |
| 1 | generic-api-key | `.env.example:39` | placeholder `REPLACE_WITH_*` pada `AEGIS_JWT_HS256_SECRET` | ✅ FP | Placeholder template, bukan secret. |
| 2 | generic-api-key | `src/utils/realRuntimeHelpers.test.ts:14` | fixture `ag_sec_<32 hex>` | ✅ FP | Fixture unit test format `sha256_salted_v1`. |
| 3 | gcp-api-key | `firebase-applet-config.json:4` | nilai `apiKey` Firebase Web (`AIza…`, dipotong) | ⚠️ ACCEPTED | Firebase **Web** API key = identifier publik yang memang tertanam di bundle SPA. Wajib dikunci via Firebase Security Rules + GCP API key restrictions. |
| 4 | generic-api-key | `src/data/policyCatalog.ts:261` | field `minKeyExchange` berisi label cipher `X25519MLKEM768` | ✅ FP | Nama field mengandung "Key" + nilai cipher memicu heuristik entropi. |
| 5 | generic-api-key | `src/utils/canvasGenerator.ts:162` | field `minKeyExchange` berisi label cipher `X25519MLKEM768` | ✅ FP | Idem. |
| 6 | generic-api-key | `src/data/seedData.ts:440` | field `minKeyExchange` berisi label cipher `X25519MLKEM768` | ✅ FP | Idem. |

**Mitigasi:** `.gitleaksignore` berisi 6 fingerprint `commit:file:rule:line` (presisi per temuan historis, dengan komentar alasan). Tidak ada allowlist path/regex global, sehingga secret baru di file mana pun tetap terdeteksi. Workflow tetap memakai default ruleset (`detect --source=/repo`); gitleaks otomatis membaca `.gitleaksignore` di root source.

**Verifikasi lokal (gitleaks v8.30.1):**
- Scan repo penuh (30 commit) dengan `.gitleaksignore` → `no leaks found` (exit 0), baik dari root repo maupun cwd lain (simulasi container `--source=/repo`).
- Negative test: repo dummy berisi `OPENAI_API_KEY="sk-proj-..."` → tetap terdeteksi (`leaks found: 1`) → rule asli tidak ikut termatikan.

**Catatan:** fingerprint terikat ke commit historis. Jika baris FP yang sama muncul lagi di commit baru (mis. baris `minKeyExchange` diubah), tambahkan fingerprint barunya ke `.gitleaksignore` — bukan dengan melonggarkan rule.

**Action item non-kode (L-5):** batasi Firebase Web API key (HTTP referrer + API restrictions di GCP Console), dan pertimbangkan memindahkan `firebase-applet-config.json` ke env build-time.

### File yang Diubah
- `.gitleaksignore` (baru, 6 fingerprint)
- `.github/workflows/build-and-push.yml` (tetap default config; tanpa flag tambahan)
