# TrustVault

TrustVault is a confidential document-sharing application where all access control, permission enforcement (`view` vs `download`), immediate revocation, and append-only audit logging are enforced on the server.

## Architecture Overview

- **Backend (`server.ts`, `src/server/app.ts`)**: Express API handling `scrypt` password hashing, server-side opaque session tokens (`SHA-256` hashed in DB), `multipart/form-data` uploads stored as binary blobs in the database, per-request authorization checks, and cryptographic hash-chained audit logs.
- **Database Layer (`src/server/db.ts`, `migrations/`)**:
  - **PostgreSQL (`pg`)** automatically enabled whenever `DATABASE_URL` (or `POSTGRES_URL`) is configured (recommended for **Vercel** and hosted production deployments).
  - **SQLite (`node:sqlite`)** persisted to `./data/trustvault.db` automatically when `DATABASE_URL` is omitted (ideal for local runs and self-contained containers).
  - Database-level `BEFORE UPDATE` and `BEFORE DELETE` triggers enforce append-only immutability on `audit_logs` in both SQLite and PostgreSQL.
- **Frontend (`src/App.tsx`, `src/client/`)**: React + Vite + Tailwind CSS workspace with **My Documents**, **Shared With Me**, **Audit Trail** (with hash-chain verification), **Account & Admin Claim**, inline sandboxed document preview, and immediate share revocation.

## Local Development

Requirements: Node.js 22+

```bash
npm install
npm run dev
```

Open `http://localhost:3000`. By default, TrustVault initializes `./data/trustvault.db` automatically using `migrations/001_initial_sqlite.sql`.

To run locally against PostgreSQL instead of SQLite:

```bash
export DATABASE_URL="postgres://user:pass@localhost:5432/trustvault"
npm run dev
```

## Running Security Tests

```bash
npm test
```

The test suite (`tests/security.test.ts`) spins up the full Express app against an isolated SQLite database and verifies Guarantees G1–G5 end-to-end.

## Deploying to Vercel with PostgreSQL

Because Vercel serverless functions are stateless and ephemeral on disk, you must connect a hosted PostgreSQL database (such as **Neon**, **Vercel Postgres**, or **Supabase**).

1. **Create a PostgreSQL Database** (e.g., via Vercel Marketplace -> Neon Postgres) and copy the connection string (`DATABASE_URL`).
2. **Push this repository to GitHub** (keep it private if required until your deadline).
3. **Import into Vercel**:
   - Framework Preset: `Other` (or Vite — `vercel.json` already defines `buildCommand`, `outputDirectory`, and `/api/*` rewrites to `api/index.ts`).
   - Add Environment Variables in Vercel Project Settings:
     - `DATABASE_URL` = your PostgreSQL connection string
     - `ADMIN_BOOTSTRAP_SECRET` = a strong secret string (recommended so only authorized operators can claim the `admin` role)
4. **Deploy**: Vercel runs `npm run build` for the React frontend and bundles `api/index.ts` along with `migrations/**`. On first `/api/*` request, `migrations/001_initial_postgres.sql` runs automatically to provision tables and append-only triggers.
