# AegisGate Firestore Security Specification

## 1. Data Invariants
1. **Identity & Privilege Isolation**: Users cannot self-assign `role: "admin"` on `users/{userId}` creation or modify `role` on update. Admin access is strictly derived from `admins/{uid}` or the verified bootstrapped admin email (`refito.backup002@gmail.com` with `email_verified == true`).
2. **Tenant Ownership Binding**: Every `Tenant`, `GatewayService`, and `OAuthClient` document must bind `ownerUid == request.auth.uid` on create and preserve `ownerUid` and `createdAt` immutably on update.
3. **Referential Integrity**: A `GatewayService` or `OAuthClient` cannot be created for a non-existent `tenantId`, and the caller must own that parent tenant (or be a verified admin).
4. **Terminal State Locking**: Once a `GatewayService` reaches `status == "deprecated"` or an `OAuthClient` reaches `status == "revoked"`, non-admin users cannot mutate it further.
5. **Temporal Integrity**: `createdAt` on create and `updatedAt` on create/update must strictly equal `request.time`.
6. **PII Isolation**: `users/{userId}` contains user email and is readable only by `userId == request.auth.uid` or a verified admin.

## 2. The Dirty Dozen Payloads (Must Return PERMISSION_DENIED)
1. **Self-Admin Escalation**: `POST /users/{uid}` with `role: "admin"` by non-admin user.
2. **Shadow Field Injection**: `POST /services/{id}` with extra undocumented field `bypassRateLimit: true`.
3. **Email Spoof Attack**: Request using admin email string where `request.auth.token.email_verified == false`.
4. **Cross-Tenant PII Read**: `GET /users/{otherUid}` by another signed-in tenant user.
5. **Orphan Service Creation**: `POST /services/{id}` referencing a non-existent `tenantId: "fake-tenant"`.
6. **Cross-Tenant Service Hijack**: `POST /services/{id}` referencing another user's existing `tenantId`.
7. **Owner Spoofing**: `POST /tenants/{id}` with `ownerUid: "victim-uid"` differing from `request.auth.uid`.
8. **Immutable Field Tampering**: `PATCH /services/{id}` attempting to overwrite `createdAt` or `ownerUid`.
9. **Client Timestamp Forgery**: `POST /tenants/{id}` with `createdAt` not matching `request.time`.
10. **ID Poisoning**: `POST /services/{id}` where `{id}` is a 200-character string or contains illegal characters (`../admin`).
11. **Unbounded Array / Value Poisoning**: `POST /services/{id}` with `routes` array size > 40 or non-map element `routes: ["invalid"]`.
12. **Terminal State Mutation**: `PATCH /oauthClients/{id}` trying to flip a `revoked` client back to `active` by non-admin.
