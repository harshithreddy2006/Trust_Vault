# TrustVault Threat Model (`THREATS.md`)

This document outlines the attack surfaces, abuse cases, and failure modes considered during the design of TrustVault, how the server and database layers mitigate each threat, and which automated tests in `tests/security.test.ts` verify the controls.

---

## 1. Unauthorized Document Access & IDOR (Guarantee G1)

**Threat:** An authenticated user (`charlie@example.com`) guesses, enumerates, or reuses a document UUID (`/api/documents/:id`, `/api/documents/:id/view`, `/api/documents/:id/download`) or calls endpoints directly outside the UI.

**Mitigations:**
- Document IDs are generated using `crypto.randomUUID()` (122 bits of entropy) rather than sequential integers.
- Every document endpoint executes `requireAuth` and queries the database for ownership (`doc.owner_id === user.id`) or an active share (`revoked_at IS NULL AND shared_with_user_id === user.id`).
- Private documents default to zero rows in `shares`; no "public" flag exists.
- Failed access attempts return `403 Forbidden` and write an `ACCESS_DENIED` record into `audit_logs`.

**Proof in Tests:** `tests/security.test.ts` → `G1: Unauthenticated and unauthorized access is refused on the server` checks unauthenticated `401` and verifies `403` across metadata, view, download, and share-list routes for an unrelated user.

---

## 2. Post-Revocation Access & Caching Replay (Guarantee G2)

**Threat:** A previously authorized user retains a direct document URL, share link (`/api/share/:token`), or cached HTTP response after the owner revokes their access.

**Mitigations:**
- Revocation executes `UPDATE shares SET revoked_at = NOW() WHERE id = ... AND revoked_at IS NULL` in a single server transaction.
- Every `/api/documents/:id/*` and `/api/share/:token/*` request queries `shares` live on every invocation and enforces `revoked_at IS NULL` AND `shared_with_user_id === req.user.id`.
- Granting a new share to the same user atomically revokes any prior active share for that `(document_id, shared_with_user_id)` pair, preventing old `share_token` values from staying valid.
- File content responses emit `Cache-Control: no-store, no-cache, must-revalidate, private` and `Pragma: no-cache` so browsers and CDNs cannot serve stale cached payloads.

**Proof in Tests:** `tests/security.test.ts` → `G2: Revocation takes effect immediately across document ID and share tokens` verifies `200` before revocation, `Cache-Control: no-store`, and immediate `403` across all 6 document and share-token URLs immediately after `DELETE /api/documents/:id/shares/:shareId`.

---

## 3. Permission Level Bypass — View vs. Download (Guarantee G3)

**Threat:** A recipient granted `view` permission calls the download endpoint (`/api/documents/:id/download` or `/api/share/:token/download`) directly via `curl` or developer tools, bypassing disabled UI buttons.

**Mitigations:**
- Download endpoints strictly require `isOwner || share.permission === 'download'`.
- Requests from `view`-only recipients are refused with `403 Forbidden` and logged as `ACCESS_DENIED`.

**Proof in Tests:** `tests/security.test.ts` → `G3 & G4` verifies that Bob with `view` permission receives `200` on `/view` and `403` on both `/api/documents/:id/download` and `/api/share/:token/download`.

---

## 4. Non-Owner Control & Privilege Escalation (Guarantee G4)

**Threat:**
1. A shared recipient or stranger calls `POST /api/documents/:id/shares`, `DELETE /api/documents/:id/shares/:shareId`, or `DELETE /api/documents/:id`.
2. A caller sends `{ "role": "admin" }` during registration or abuses admin bootstrap endpoints.

**Mitigations:**
- All share-management and document-deletion routes verify `doc.owner_id === user.id || user.role === 'admin'`. Recipients (`view` or `download`) receive `403 Forbidden`.
- `POST /api/auth/register` hardcodes `role: 'user'` and ignores any client-provided role.
- `POST /api/admin/claim` enforces `crypto.timingSafeEqual` against `process.env.ADMIN_BOOTSTRAP_SECRET` when configured, or atomically locks after a single first-run admin is claimed.

**Proof in Tests:** `tests/security.test.ts` verifies registration ignores `role: 'admin'` and confirms both `bobToken` (recipient) and `charlieToken` (stranger) receive `403` on share, revoke, and delete attempts.

---

## 5. Audit Trail Tampering, Gaps, and Leakage (Guarantee G5)

**Threat:**
1. A user or attacker attempts to edit or delete audit log entries via API routes or direct SQL updates.
2. Deleting a document cascades and erases its historical audit trail.
3. A user queries another owner's audit logs (`GET /api/audit-logs?documentId=...`).

**Mitigations:**
- **API layer:** `PUT`, `PATCH`, and `DELETE` on `/api/audit-logs*` return `405 Method Not Allowed`. Non-admins can only read logs where `document_owner_id === user.id` (or their own session events).
- **Database triggers:** Both SQLite (`migrations/001_initial_sqlite.sql`) and PostgreSQL (`migrations/001_initial_postgres.sql`) define `BEFORE UPDATE` and `BEFORE DELETE` triggers on `audit_logs` that abort any mutation at the storage engine level.
- **No cascade delete on logs:** `audit_logs.document_id` carries no `ON DELETE CASCADE` foreign key; `document_title` and `document_owner_id` are snapshotted at write time so deleting a document never erases its audit history.
- **Cryptographic hash chain:** Inside an exclusive/immediate DB transaction, each audit row stores `prev_hash` (linking to the previous row's `entry_hash`) and `entry_hash = SHA-256(canonical_fields)`. `GET /api/audit-logs/verify` recomputes the entire chain to detect out-of-band tampering.

**Proof in Tests:** `tests/security.test.ts` → `G5` verifies `403` on cross-owner audit reads, `405` on HTTP mutations, intact `UPLOAD`/`DELETE` history after document deletion, trigger rejection on raw SQL `UPDATE`, and `valid: true` from `/api/audit-logs/verify`.

---

## 6. Stored XSS, Credential Theft & CSRF

**Threat:**
- Uploading an `.html` or `.svg` file with embedded `<script>` tags and viewing it inline.
- Stealing session tokens from `localStorage` via XSS, or cross-site request forgery against cookie sessions.

**Mitigations:**
- Inline view responses include `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff`.
- Session tokens are hashed with `SHA-256` before DB storage (`sessions.token_hash`), stored only in React memory + `HttpOnly; SameSite=None; Secure; Partitioned` cookies (never `localStorage`), and passwords are salted + hashed with `crypto.scryptSync`.
- Cookie-authenticated state mutations without an `Authorization: Bearer` header require either `X-Requested-With: TrustVault` or same-host `Origin` verification.
