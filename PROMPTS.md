# Engineering & AI Prompt Log (`PROMPTS.md`)

This log documents key engineering decisions, pitfalls caught during implementation, and how each security guarantee was verified.

## 1. Persistent Database & Serverless Deployment Trade-off
- **Decision:** Local filesystem storage (`uploads/` directory) and local SQLite files do not persist across serverless function invocations on Vercel.
- **Resolution:** Built a dual-dialect database layer (`src/server/db.ts`) with separate SQL migrations for SQLite (`migrations/001_initial_sqlite.sql`) and PostgreSQL (`migrations/001_initial_postgres.sql`), storing uploaded file contents directly as `BLOB` / `BYTEA` in the database so documents survive across serverless cold starts when deployed with `DATABASE_URL`.

## 2. Immediate Revocation vs. Share Tokens & Browser Caching
- **Pitfall caught:** Issuing stateless signed JWT share links cannot be revoked immediately without maintaining server state, and browser `GET` responses can be cached locally after access is revoked.
- **Resolution:**
  - Share tokens are opaque random values stored in the `shares` table with `revoked_at`.
  - `/api/share/:token/*` still requires authentication and checks `share.shared_with_user_id === req.user.id && share.revoked_at === null` on every request.
  - Re-sharing with the same user atomically revokes prior active tokens for that `(document_id, shared_with_user_id)` pair.
  - All document preview and download endpoints emit `Cache-Control: no-store, no-cache, must-revalidate, private`.

## 3. Keeping Audit History Intact After Document Deletion
- **Pitfall caught:** Placing `ON DELETE CASCADE` on `audit_logs.document_id` would silently wipe a document's entire access trail when the owner deletes the document.
- **Resolution:** Removed cascading foreign keys from `audit_logs`, snapshotted `document_title` and `document_owner_id` on every log insert, and added `BEFORE UPDATE` / `BEFORE DELETE` database triggers plus an exclusive-locked SHA-256 hash chain (`prev_hash` -> `entry_hash`) verifiable via `/api/audit-logs/verify`.

## 4. Inline File Preview XSS Prevention
- **Pitfall caught:** Serving uploaded `.html` or `.svg` documents with `Content-Disposition: inline` on the same origin would allow stored XSS execution.
- **Resolution:** Added `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff` on `/view` responses, and rendered binary/PDF previews inside a restricted sandboxed iframe.
