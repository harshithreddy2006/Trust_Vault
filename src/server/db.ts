import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import type { DatabaseSync } from 'node:sqlite';
import { Pool } from 'pg';
import { computeAuditEntryHash } from './crypto.ts';
import type {
  AuditAction,
  AuditLogEntry,
  AuditVerificationResult,
  DocumentRecord,
  DocumentSummary,
  PublicUser,
  SessionRecord,
  SharePermission,
  ShareRecord,
  ShareWithRecipient,
  SharedDocumentSummary,
  UserRecord,
  UserRole,
} from './types.ts';

export interface AppendAuditInput {
  actorId: string | null;
  actorEmail: string;
  action: AuditAction;
  documentId?: string | null;
  documentTitle?: string | null;
  documentOwnerId?: string | null;
  targetUserEmail?: string | null;
  permission?: string | null;
  ipAddress?: string | null;
  userAgent?: string | null;
  details?: string | null;
}

export interface CreateDocumentInput {
  id: string;
  ownerId: string;
  title: string;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
  sha256Hash: string;
  contentBlob: Buffer;
}

export interface TrustVaultDb {
  readonly dialect: 'sqlite' | 'postgres';
  init(): Promise<void>;
  close(): Promise<void>;

  createUser(input: {
    id: string;
    email: string;
    name: string;
    passwordHash: string;
    role?: UserRole;
  }): Promise<PublicUser>;
  getUserByEmail(email: string): Promise<UserRecord | null>;
  getUserById(id: string): Promise<UserRecord | null>;
  countAdmins(): Promise<number>;
  promoteUserToAdmin(userId: string): Promise<PublicUser | null>;
  promoteFirstAdminIfNone(userId: string): Promise<{ promoted: boolean; user: PublicUser | null }>;

  createSession(input: {
    id: string;
    userId: string;
    tokenHash: string;
    expiresAt: string;
  }): Promise<SessionRecord>;
  getSessionWithUser(tokenHash: string): Promise<{ session: SessionRecord; user: PublicUser } | null>;
  deleteSessionByTokenHash(tokenHash: string): Promise<void>;
  deleteExpiredSessions(): Promise<void>;

  createDocument(input: CreateDocumentInput): Promise<DocumentSummary>;
  getDocumentById(id: string): Promise<DocumentRecord | null>;
  getDocumentSummaryById(id: string): Promise<DocumentSummary | null>;
  listOwnedDocuments(ownerId: string): Promise<DocumentSummary[]>;
  listSharedDocuments(userId: string): Promise<SharedDocumentSummary[]>;
  deleteDocument(id: string): Promise<boolean>;

  createOrReplaceShare(input: {
    id: string;
    documentId: string;
    ownerId: string;
    sharedWithUserId: string;
    permission: SharePermission;
    shareToken: string;
  }): Promise<ShareRecord>;
  getActiveShareForUser(documentId: string, userId: string): Promise<ShareRecord | null>;
  getShareByToken(shareToken: string): Promise<ShareRecord | null>;
  getShareById(shareId: string): Promise<ShareRecord | null>;
  listSharesForDocument(documentId: string): Promise<ShareWithRecipient[]>;
  revokeShare(shareId: string, documentId: string): Promise<ShareRecord | null>;

  appendAuditLog(input: AppendAuditInput): Promise<AuditLogEntry>;
  listAuditLogsForAdmin(filters?: { documentId?: string; action?: string; limit?: number }): Promise<AuditLogEntry[]>;
  listAuditLogsForOwner(ownerId: string, filters?: { documentId?: string; action?: string; limit?: number }): Promise<AuditLogEntry[]>;
  verifyAuditChain(): Promise<AuditVerificationResult>;
  // Test helper: checks whether DB triggers block direct modification
  rawAttemptMutateAuditLogForTest?(id: string): Promise<void>;
}

function toPublicUser(row: UserRecord): PublicUser {
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    role: row.role,
    created_at: row.created_at,
  };
}

function readMigrationSql(filename: string): string {
  const hereDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(process.cwd(), 'migrations', filename),
    path.resolve(hereDir, '../../migrations', filename),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return fs.readFileSync(candidate, 'utf8');
    }
  }
  throw new Error(`Migration file not found: ${filename}`);
}

class SqliteTrustVaultDb implements TrustVaultDb {
  readonly dialect = 'sqlite' as const;
  private db: DatabaseSync | null = null;
  private readonly dbPath: string;
  private initialized = false;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
  }

  private getConn(): DatabaseSync {
    if (!this.db) {
      throw new Error('SQLite database is not initialized');
    }
    return this.db;
  }

  async init(): Promise<void> {
    if (this.initialized) return;
    const { DatabaseSync } = await import('node:sqlite');
    if (this.dbPath !== ':memory:') {
      const dir = path.dirname(this.dbPath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
    }
    this.db = new DatabaseSync(this.dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');

    const sql = readMigrationSql('001_initial_sqlite.sql');
    this.db.exec(sql);
    this.db
      .prepare('INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)')
      .run('001_initial', new Date().toISOString());
    this.initialized = true;
  }

  async close(): Promise<void> {
    if (this.db) {
      this.db.close();
      this.db = null;
      this.initialized = false;
    }
  }

  async createUser(input: {
    id: string;
    email: string;
    name: string;
    passwordHash: string;
    role?: UserRole;
  }): Promise<PublicUser> {
    const conn = this.getConn();
    const now = new Date().toISOString();
    const role: UserRole = input.role ?? 'user';
    const email = input.email.trim().toLowerCase();
    conn
      .prepare(
        'INSERT INTO users (id, email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      )
      .run(input.id, email, input.name.trim(), input.passwordHash, role, now);
    return {
      id: input.id,
      email,
      name: input.name.trim(),
      role,
      created_at: now,
    };
  }

  async getUserByEmail(email: string): Promise<UserRecord | null> {
    const conn = this.getConn();
    const row = conn
      .prepare('SELECT id, email, name, password_hash, role, created_at FROM users WHERE email = ?')
      .get(email.trim().toLowerCase()) as UserRecord | undefined;
    return row ?? null;
  }

  async getUserById(id: string): Promise<UserRecord | null> {
    const conn = this.getConn();
    const row = conn
      .prepare('SELECT id, email, name, password_hash, role, created_at FROM users WHERE id = ?')
      .get(id) as UserRecord | undefined;
    return row ?? null;
  }

  async countAdmins(): Promise<number> {
    const conn = this.getConn();
    const row = conn
      .prepare("SELECT COUNT(*) as cnt FROM users WHERE role = 'admin'")
      .get() as { cnt: number };
    return Number(row.cnt);
  }

  async promoteUserToAdmin(userId: string): Promise<PublicUser | null> {
    const conn = this.getConn();
    conn.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(userId);
    const updated = await this.getUserById(userId);
    return updated ? toPublicUser(updated) : null;
  }

  async promoteFirstAdminIfNone(userId: string): Promise<{ promoted: boolean; user: PublicUser | null }> {
    const conn = this.getConn();
    conn.exec('BEGIN IMMEDIATE');
    try {
      const row = conn
        .prepare("SELECT COUNT(*) as cnt FROM users WHERE role = 'admin'")
        .get() as { cnt: number };
      if (Number(row.cnt) > 0) {
        conn.exec('ROLLBACK');
        const current = await this.getUserById(userId);
        return { promoted: false, user: current ? toPublicUser(current) : null };
      }
      conn.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(userId);
      conn.exec('COMMIT');
      const updated = await this.getUserById(userId);
      return { promoted: Boolean(updated), user: updated ? toPublicUser(updated) : null };
    } catch (err) {
      conn.exec('ROLLBACK');
      throw err;
    }
  }

  async createSession(input: {
    id: string;
    userId: string;
    tokenHash: string;
    expiresAt: string;
  }): Promise<SessionRecord> {
    const conn = this.getConn();
    const now = new Date().toISOString();
    conn
      .prepare(
        'INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?)'
      )
      .run(input.id, input.userId, input.tokenHash, now, input.expiresAt);
    return {
      id: input.id,
      user_id: input.userId,
      token_hash: input.tokenHash,
      created_at: now,
      expires_at: input.expiresAt,
    };
  }

  async getSessionWithUser(tokenHash: string): Promise<{ session: SessionRecord; user: PublicUser } | null> {
    const conn = this.getConn();
    const row = conn
      .prepare(
        `SELECT s.id as s_id, s.user_id as s_user_id, s.token_hash as s_token_hash,
                s.created_at as s_created_at, s.expires_at as s_expires_at,
                u.id as u_id, u.email as u_email, u.name as u_name, u.role as u_role, u.created_at as u_created_at
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?`
      )
      .get(tokenHash) as Record<string, string> | undefined;

    if (!row) return null;
    if (new Date(row.s_expires_at).getTime() <= Date.now()) {
      await this.deleteSessionByTokenHash(tokenHash);
      return null;
    }

    return {
      session: {
        id: row.s_id,
        user_id: row.s_user_id,
        token_hash: row.s_token_hash,
        created_at: row.s_created_at,
        expires_at: row.s_expires_at,
      },
      user: {
        id: row.u_id,
        email: row.u_email,
        name: row.u_name,
        role: row.u_role as UserRole,
        created_at: row.u_created_at,
      },
    };
  }

  async deleteSessionByTokenHash(tokenHash: string): Promise<void> {
    const conn = this.getConn();
    conn.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
  }

  async deleteExpiredSessions(): Promise<void> {
    const conn = this.getConn();
    conn.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(new Date().toISOString());
  }

  async createDocument(input: CreateDocumentInput): Promise<DocumentSummary> {
    const conn = this.getConn();
    const now = new Date().toISOString();
    conn
      .prepare(
        `INSERT INTO documents (id, owner_id, title, original_filename, mime_type, size_bytes, sha256_hash, content_blob, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        input.id,
        input.ownerId,
        input.title,
        input.originalFilename,
        input.mimeType,
        input.sizeBytes,
        input.sha256Hash,
        input.contentBlob,
        now
      );
    const summary = await this.getDocumentSummaryById(input.id);
    if (!summary) {
      throw new Error('Failed to load created document');
    }
    return summary;
  }

  async getDocumentById(id: string): Promise<DocumentRecord | null> {
    const conn = this.getConn();
    const row = conn
      .prepare(
        `SELECT id, owner_id, title, original_filename, mime_type, size_bytes, sha256_hash, content_blob, created_at
         FROM documents WHERE id = ?`
      )
      .get(id) as (Omit<DocumentRecord, 'content_blob'> & { content_blob: Uint8Array }) | undefined;
    if (!row) return null;
    return {
      ...row,
      size_bytes: Number(row.size_bytes),
      content_blob: Buffer.from(row.content_blob),
    };
  }

  async getDocumentSummaryById(id: string): Promise<DocumentSummary | null> {
    const conn = this.getConn();
    const row = conn
      .prepare(
        `SELECT d.id, d.owner_id, u.email as owner_email, u.name as owner_name,
                d.title, d.original_filename, d.mime_type, d.size_bytes, d.sha256_hash, d.created_at,
                (SELECT COUNT(*) FROM shares s WHERE s.document_id = d.id AND s.revoked_at IS NULL) as share_count
         FROM documents d
         JOIN users u ON u.id = d.owner_id
         WHERE d.id = ?`
      )
      .get(id) as (DocumentSummary & { share_count: number }) | undefined;
    if (!row) return null;
    return {
      ...row,
      size_bytes: Number(row.size_bytes),
      share_count: Number(row.share_count),
    };
  }

  async listOwnedDocuments(ownerId: string): Promise<DocumentSummary[]> {
    const conn = this.getConn();
    const rows = conn
      .prepare(
        `SELECT d.id, d.owner_id, u.email as owner_email, u.name as owner_name,
                d.title, d.original_filename, d.mime_type, d.size_bytes, d.sha256_hash, d.created_at,
                (SELECT COUNT(*) FROM shares s WHERE s.document_id = d.id AND s.revoked_at IS NULL) as share_count
         FROM documents d
         JOIN users u ON u.id = d.owner_id
         WHERE d.owner_id = ?
         ORDER BY d.created_at DESC`
      )
      .all(ownerId) as unknown as Array<DocumentSummary & { share_count: number }>;
    return rows.map((r) => ({
      ...r,
      size_bytes: Number(r.size_bytes),
      share_count: Number(r.share_count),
    }));
  }

  async listSharedDocuments(userId: string): Promise<SharedDocumentSummary[]> {
    const conn = this.getConn();
    const rows = conn
      .prepare(
        `SELECT d.id, s.id as share_id, s.share_token, s.permission, s.created_at as shared_at,
                d.owner_id, u.email as owner_email, u.name as owner_name,
                d.title, d.original_filename, d.mime_type, d.size_bytes, d.sha256_hash, d.created_at
         FROM shares s
         JOIN documents d ON d.id = s.document_id
         JOIN users u ON u.id = d.owner_id
         WHERE s.shared_with_user_id = ? AND s.revoked_at IS NULL
         ORDER BY s.created_at DESC`
      )
      .all(userId) as unknown as SharedDocumentSummary[];
    return rows.map((r) => ({
      ...r,
      size_bytes: Number(r.size_bytes),
    }));
  }

  async deleteDocument(id: string): Promise<boolean> {
    const conn = this.getConn();
    const res = conn.prepare('DELETE FROM documents WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  async createOrReplaceShare(input: {
    id: string;
    documentId: string;
    ownerId: string;
    sharedWithUserId: string;
    permission: SharePermission;
    shareToken: string;
  }): Promise<ShareRecord> {
    const conn = this.getConn();
    const now = new Date().toISOString();
    conn.exec('BEGIN IMMEDIATE');
    try {
      // Revoke any existing active shares for this document + recipient so old share tokens never remain valid
      conn
        .prepare(
          'UPDATE shares SET revoked_at = ? WHERE document_id = ? AND shared_with_user_id = ? AND revoked_at IS NULL'
        )
        .run(now, input.documentId, input.sharedWithUserId);

      conn
        .prepare(
          `INSERT INTO shares (id, document_id, owner_id, shared_with_user_id, permission, share_token, created_at, revoked_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`
        )
        .run(
          input.id,
          input.documentId,
          input.ownerId,
          input.sharedWithUserId,
          input.permission,
          input.shareToken,
          now
        );
      conn.exec('COMMIT');
      return {
        id: input.id,
        document_id: input.documentId,
        owner_id: input.ownerId,
        shared_with_user_id: input.sharedWithUserId,
        permission: input.permission,
        share_token: input.shareToken,
        created_at: now,
        revoked_at: null,
      };
    } catch (err) {
      conn.exec('ROLLBACK');
      throw err;
    }
  }

  async getActiveShareForUser(documentId: string, userId: string): Promise<ShareRecord | null> {
    const conn = this.getConn();
    const row = conn
      .prepare(
        `SELECT id, document_id, owner_id, shared_with_user_id, permission, share_token, created_at, revoked_at
         FROM shares
         WHERE document_id = ? AND shared_with_user_id = ? AND revoked_at IS NULL
         ORDER BY created_at DESC LIMIT 1`
      )
      .get(documentId, userId) as ShareRecord | undefined;
    return row ?? null;
  }

  async getShareByToken(shareToken: string): Promise<ShareRecord | null> {
    const conn = this.getConn();
    const row = conn
      .prepare(
        `SELECT id, document_id, owner_id, shared_with_user_id, permission, share_token, created_at, revoked_at
         FROM shares
         WHERE share_token = ?`
      )
      .get(shareToken) as ShareRecord | undefined;
    return row ?? null;
  }

  async getShareById(shareId: string): Promise<ShareRecord | null> {
    const conn = this.getConn();
    const row = conn
      .prepare(
        `SELECT id, document_id, owner_id, shared_with_user_id, permission, share_token, created_at, revoked_at
         FROM shares
         WHERE id = ?`
      )
      .get(shareId) as ShareRecord | undefined;
    return row ?? null;
  }

  async listSharesForDocument(documentId: string): Promise<ShareWithRecipient[]> {
    const conn = this.getConn();
    return conn
      .prepare(
        `SELECT s.id, s.document_id, s.shared_with_user_id,
                u.email as recipient_email, u.name as recipient_name,
                s.permission, s.share_token, s.created_at, s.revoked_at
         FROM shares s
         JOIN users u ON u.id = s.shared_with_user_id
         WHERE s.document_id = ?
         ORDER BY (s.revoked_at IS NOT NULL) ASC, s.created_at DESC`
      )
      .all(documentId) as unknown as ShareWithRecipient[];
  }

  async revokeShare(shareId: string, documentId: string): Promise<ShareRecord | null> {
    const conn = this.getConn();
    const now = new Date().toISOString();
    const existing = conn
      .prepare(
        `SELECT id, document_id, owner_id, shared_with_user_id, permission, share_token, created_at, revoked_at
         FROM shares WHERE id = ? AND document_id = ? AND revoked_at IS NULL`
      )
      .get(shareId, documentId) as ShareRecord | undefined;
    if (!existing) return null;

    conn
      .prepare('UPDATE shares SET revoked_at = ? WHERE id = ? AND document_id = ? AND revoked_at IS NULL')
      .run(now, shareId, documentId);

    return {
      ...existing,
      revoked_at: now,
    };
  }

  async appendAuditLog(input: AppendAuditInput): Promise<AuditLogEntry> {
    const conn = this.getConn();
    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();

    conn.exec('BEGIN IMMEDIATE');
    try {
      const last = conn
        .prepare('SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1')
        .get() as { entry_hash: string } | undefined;
      const prevHash = last ? last.entry_hash : 'GENESIS';
      const entryHash = computeAuditEntryHash({
        id,
        prevHash,
        actorId: input.actorId,
        actorEmail: input.actorEmail,
        action: input.action,
        documentId: input.documentId ?? null,
        documentTitle: input.documentTitle ?? null,
        documentOwnerId: input.documentOwnerId ?? null,
        targetUserEmail: input.targetUserEmail ?? null,
        permission: input.permission ?? null,
        ipAddress: input.ipAddress ?? null,
        userAgent: input.userAgent ?? null,
        details: input.details ?? null,
        createdAt,
      });

      const res = conn
        .prepare(
          `INSERT INTO audit_logs (
            id, actor_id, actor_email, action, document_id, document_title,
            document_owner_id, target_user_email, permission, ip_address,
            user_agent, details, prev_hash, entry_hash, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          id,
          input.actorId,
          input.actorEmail,
          input.action,
          input.documentId ?? null,
          input.documentTitle ?? null,
          input.documentOwnerId ?? null,
          input.targetUserEmail ?? null,
          input.permission ?? null,
          input.ipAddress ?? null,
          input.userAgent ?? null,
          input.details ?? null,
          prevHash,
          entryHash,
          createdAt
        );
      conn.exec('COMMIT');

      return {
        seq: Number(res.lastInsertRowid),
        id,
        actor_id: input.actorId,
        actor_email: input.actorEmail,
        action: input.action,
        document_id: input.documentId ?? null,
        document_title: input.documentTitle ?? null,
        document_owner_id: input.documentOwnerId ?? null,
        target_user_email: input.targetUserEmail ?? null,
        permission: input.permission ?? null,
        ip_address: input.ipAddress ?? null,
        user_agent: input.userAgent ?? null,
        details: input.details ?? null,
        prev_hash: prevHash,
        entry_hash: entryHash,
        created_at: createdAt,
      };
    } catch (err) {
      conn.exec('ROLLBACK');
      throw err;
    }
  }

  async listAuditLogsForAdmin(filters?: {
    documentId?: string;
    action?: string;
    limit?: number;
  }): Promise<AuditLogEntry[]> {
    const conn = this.getConn();
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filters?.documentId) {
      clauses.push('document_id = ?');
      params.push(filters.documentId);
    }
    if (filters?.action) {
      clauses.push('action = ?');
      params.push(filters.action);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(filters?.limit ?? 200, 1), 500);
    params.push(limit);

    const rows = conn
      .prepare(`SELECT * FROM audit_logs ${where} ORDER BY seq DESC LIMIT ?`)
      .all(...params) as unknown as AuditLogEntry[];
    return rows.map((r) => ({ ...r, seq: Number(r.seq) }));
  }

  async listAuditLogsForOwner(
    ownerId: string,
    filters?: { documentId?: string; action?: string; limit?: number }
  ): Promise<AuditLogEntry[]> {
    const conn = this.getConn();
    const clauses: string[] = ['(document_owner_id = ? OR (document_id IS NULL AND actor_id = ?))'];
    const params: Array<string | number> = [ownerId, ownerId];

    if (filters?.documentId) {
      clauses.push('document_id = ?');
      params.push(filters.documentId);
    }
    if (filters?.action) {
      clauses.push('action = ?');
      params.push(filters.action);
    }
    const limit = Math.min(Math.max(filters?.limit ?? 200, 1), 500);
    params.push(limit);

    const rows = conn
      .prepare(`SELECT * FROM audit_logs WHERE ${clauses.join(' AND ')} ORDER BY seq DESC LIMIT ?`)
      .all(...params) as unknown as AuditLogEntry[];
    return rows.map((r) => ({ ...r, seq: Number(r.seq) }));
  }

  async verifyAuditChain(): Promise<AuditVerificationResult> {
    const conn = this.getConn();
    const rows = conn
      .prepare('SELECT * FROM audit_logs ORDER BY seq ASC')
      .all() as unknown as AuditLogEntry[];

    let expectedPrev = 'GENESIS';
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return {
          valid: false,
          totalEntries: rows.length,
          brokenAtSeq: Number(row.seq),
          brokenEntryId: row.id,
          reason: `Chain link mismatch at sequence ${row.seq}: expected prev_hash ${expectedPrev}, found ${row.prev_hash}`,
          checkedAt: new Date().toISOString(),
        };
      }
      const recomputed = computeAuditEntryHash({
        id: row.id,
        prevHash: row.prev_hash,
        actorId: row.actor_id,
        actorEmail: row.actor_email,
        action: row.action,
        documentId: row.document_id,
        documentTitle: row.document_title,
        documentOwnerId: row.document_owner_id,
        targetUserEmail: row.target_user_email,
        permission: row.permission,
        ipAddress: row.ip_address,
        userAgent: row.user_agent,
        details: row.details,
        createdAt: row.created_at,
      });
      if (recomputed !== row.entry_hash) {
        return {
          valid: false,
          totalEntries: rows.length,
          brokenAtSeq: Number(row.seq),
          brokenEntryId: row.id,
          reason: `Payload hash mismatch at sequence ${row.seq}`,
          checkedAt: new Date().toISOString(),
        };
      }
      expectedPrev = row.entry_hash;
    }

    return {
      valid: true,
      totalEntries: rows.length,
      brokenAtSeq: null,
      brokenEntryId: null,
      reason: null,
      checkedAt: new Date().toISOString(),
    };
  }

  async rawAttemptMutateAuditLogForTest(id: string): Promise<void> {
    const conn = this.getConn();
    conn.prepare("UPDATE audit_logs SET action = 'VIEW' WHERE id = ?").run(id);
  }
}

class PostgresTrustVaultDb implements TrustVaultDb {
  readonly dialect = 'postgres' as const;
  private pool: Pool;
  private initialized = false;

  constructor(connectionString: string) {
    const isLocal =
      connectionString.includes('localhost') ||
      connectionString.includes('127.0.0.1');
    this.pool = new Pool({
      connectionString,
      ssl: isLocal ? false : { rejectUnauthorized: false },
      max: 10,
    });
  }

  async init(): Promise<void> {
    if (this.initialized) return;

    // Serialize cold-start migrations across concurrent serverless instances.
    // A dedicated client is required because PostgreSQL advisory locks are session-scoped.
    const client = await this.pool.connect();
    let lockAcquired = false;
    try {
      await client.query('SELECT pg_advisory_lock(741928364)');
      lockAcquired = true;

      const sql = readMigrationSql('001_initial_postgres.sql');
      await client.query(sql);
      await client.query(
        'INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING',
        ['001_initial']
      );
      this.initialized = true;
    } finally {
      try {
        if (lockAcquired) {
          await client.query('SELECT pg_advisory_unlock(741928364)');
        }
      } finally {
        client.release();
      }
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
    this.initialized = false;
  }

  async createUser(input: {
    id: string;
    email: string;
    name: string;
    passwordHash: string;
    role?: UserRole;
  }): Promise<PublicUser> {
    const now = new Date().toISOString();
    const role: UserRole = input.role ?? 'user';
    const email = input.email.trim().toLowerCase();
    await this.pool.query(
      'INSERT INTO users (id, email, name, password_hash, role, created_at) VALUES ($1, $2, $3, $4, $5, $6)',
      [input.id, email, input.name.trim(), input.passwordHash, role, now]
    );
    return { id: input.id, email, name: input.name.trim(), role, created_at: now };
  }

  async getUserByEmail(email: string): Promise<UserRecord | null> {
    const res = await this.pool.query(
      'SELECT id, email, name, password_hash, role, created_at FROM users WHERE email = $1',
      [email.trim().toLowerCase()]
    );
    return (res.rows[0] as UserRecord | undefined) ?? null;
  }

  async getUserById(id: string): Promise<UserRecord | null> {
    const res = await this.pool.query(
      'SELECT id, email, name, password_hash, role, created_at FROM users WHERE id = $1',
      [id]
    );
    return (res.rows[0] as UserRecord | undefined) ?? null;
  }

  async countAdmins(): Promise<number> {
    const res = await this.pool.query("SELECT COUNT(*)::int AS cnt FROM users WHERE role = 'admin'");
    return Number(res.rows[0]?.cnt ?? 0);
  }

  async promoteUserToAdmin(userId: string): Promise<PublicUser | null> {
    await this.pool.query("UPDATE users SET role = 'admin' WHERE id = $1", [userId]);
    const updated = await this.getUserById(userId);
    return updated ? toPublicUser(updated) : null;
  }

  async promoteFirstAdminIfNone(userId: string): Promise<{ promoted: boolean; user: PublicUser | null }> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(90211)');
      const countRes = await client.query("SELECT COUNT(*)::int AS cnt FROM users WHERE role = 'admin'");
      if (Number(countRes.rows[0]?.cnt ?? 0) > 0) {
        await client.query('ROLLBACK');
        const current = await this.getUserById(userId);
        return { promoted: false, user: current ? toPublicUser(current) : null };
      }
      await client.query("UPDATE users SET role = 'admin' WHERE id = $1", [userId]);
      await client.query('COMMIT');
      const updated = await this.getUserById(userId);
      return { promoted: Boolean(updated), user: updated ? toPublicUser(updated) : null };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async createSession(input: {
    id: string;
    userId: string;
    tokenHash: string;
    expiresAt: string;
  }): Promise<SessionRecord> {
    const now = new Date().toISOString();
    await this.pool.query(
      'INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)',
      [input.id, input.userId, input.tokenHash, now, input.expiresAt]
    );
    return {
      id: input.id,
      user_id: input.userId,
      token_hash: input.tokenHash,
      created_at: now,
      expires_at: input.expiresAt,
    };
  }

  async getSessionWithUser(tokenHash: string): Promise<{ session: SessionRecord; user: PublicUser } | null> {
    const res = await this.pool.query(
      `SELECT s.id AS s_id, s.user_id AS s_user_id, s.token_hash AS s_token_hash,
              s.created_at AS s_created_at, s.expires_at AS s_expires_at,
              u.id AS u_id, u.email AS u_email, u.name AS u_name, u.role AS u_role, u.created_at AS u_created_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1`,
      [tokenHash]
    );
    const row = res.rows[0];
    if (!row) return null;
    if (new Date(row.s_expires_at).getTime() <= Date.now()) {
      await this.deleteSessionByTokenHash(tokenHash);
      return null;
    }
    return {
      session: {
        id: row.s_id,
        user_id: row.s_user_id,
        token_hash: row.s_token_hash,
        created_at: row.s_created_at,
        expires_at: row.s_expires_at,
      },
      user: {
        id: row.u_id,
        email: row.u_email,
        name: row.u_name,
        role: row.u_role as UserRole,
        created_at: row.u_created_at,
      },
    };
  }

  async deleteSessionByTokenHash(tokenHash: string): Promise<void> {
    await this.pool.query('DELETE FROM sessions WHERE token_hash = $1', [tokenHash]);
  }

  async deleteExpiredSessions(): Promise<void> {
    await this.pool.query('DELETE FROM sessions WHERE expires_at <= $1', [new Date().toISOString()]);
  }

  async createDocument(input: CreateDocumentInput): Promise<DocumentSummary> {
    const now = new Date().toISOString();
    await this.pool.query(
      `INSERT INTO documents (id, owner_id, title, original_filename, mime_type, size_bytes, sha256_hash, content_blob, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        input.id,
        input.ownerId,
        input.title,
        input.originalFilename,
        input.mimeType,
        input.sizeBytes,
        input.sha256Hash,
        input.contentBlob,
        now,
      ]
    );
    const summary = await this.getDocumentSummaryById(input.id);
    if (!summary) throw new Error('Failed to load created document');
    return summary;
  }

  async getDocumentById(id: string): Promise<DocumentRecord | null> {
    const res = await this.pool.query(
      'SELECT id, owner_id, title, original_filename, mime_type, size_bytes, sha256_hash, content_blob, created_at FROM documents WHERE id = $1',
      [id]
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      ...row,
      size_bytes: Number(row.size_bytes),
      content_blob: Buffer.from(row.content_blob),
    };
  }

  async getDocumentSummaryById(id: string): Promise<DocumentSummary | null> {
    const res = await this.pool.query(
      `SELECT d.id, d.owner_id, u.email AS owner_email, u.name AS owner_name,
              d.title, d.original_filename, d.mime_type, d.size_bytes, d.sha256_hash, d.created_at,
              (SELECT COUNT(*)::int FROM shares s WHERE s.document_id = d.id AND s.revoked_at IS NULL) AS share_count
       FROM documents d
       JOIN users u ON u.id = d.owner_id
       WHERE d.id = $1`,
      [id]
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      ...row,
      size_bytes: Number(row.size_bytes),
      share_count: Number(row.share_count),
    };
  }

  async listOwnedDocuments(ownerId: string): Promise<DocumentSummary[]> {
    const res = await this.pool.query(
      `SELECT d.id, d.owner_id, u.email AS owner_email, u.name AS owner_name,
              d.title, d.original_filename, d.mime_type, d.size_bytes, d.sha256_hash, d.created_at,
              (SELECT COUNT(*)::int FROM shares s WHERE s.document_id = d.id AND s.revoked_at IS NULL) AS share_count
       FROM documents d
       JOIN users u ON u.id = d.owner_id
       WHERE d.owner_id = $1
       ORDER BY d.created_at DESC`,
      [ownerId]
    );
    return res.rows.map((r) => ({
      ...r,
      size_bytes: Number(r.size_bytes),
      share_count: Number(r.share_count),
    }));
  }

  async listSharedDocuments(userId: string): Promise<SharedDocumentSummary[]> {
    const res = await this.pool.query(
      `SELECT d.id, s.id AS share_id, s.share_token, s.permission, s.created_at AS shared_at,
              d.owner_id, u.email AS owner_email, u.name AS owner_name,
              d.title, d.original_filename, d.mime_type, d.size_bytes, d.sha256_hash, d.created_at
       FROM shares s
       JOIN documents d ON d.id = s.document_id
       JOIN users u ON u.id = d.owner_id
       WHERE s.shared_with_user_id = $1 AND s.revoked_at IS NULL
       ORDER BY s.created_at DESC`,
      [userId]
    );
    return res.rows.map((r) => ({
      ...r,
      size_bytes: Number(r.size_bytes),
    }));
  }

  async deleteDocument(id: string): Promise<boolean> {
    const res = await this.pool.query('DELETE FROM documents WHERE id = $1', [id]);
    return (res.rowCount ?? 0) > 0;
  }

  async createOrReplaceShare(input: {
    id: string;
    documentId: string;
    ownerId: string;
    sharedWithUserId: string;
    permission: SharePermission;
    shareToken: string;
  }): Promise<ShareRecord> {
    const now = new Date().toISOString();
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        'UPDATE shares SET revoked_at = $1 WHERE document_id = $2 AND shared_with_user_id = $3 AND revoked_at IS NULL',
        [now, input.documentId, input.sharedWithUserId]
      );
      await client.query(
        `INSERT INTO shares (id, document_id, owner_id, shared_with_user_id, permission, share_token, created_at, revoked_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)`,
        [
          input.id,
          input.documentId,
          input.ownerId,
          input.sharedWithUserId,
          input.permission,
          input.shareToken,
          now,
        ]
      );
      await client.query('COMMIT');
      return {
        id: input.id,
        document_id: input.documentId,
        owner_id: input.ownerId,
        shared_with_user_id: input.sharedWithUserId,
        permission: input.permission,
        share_token: input.shareToken,
        created_at: now,
        revoked_at: null,
      };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async getActiveShareForUser(documentId: string, userId: string): Promise<ShareRecord | null> {
    const res = await this.pool.query(
      `SELECT id, document_id, owner_id, shared_with_user_id, permission, share_token, created_at, revoked_at
       FROM shares
       WHERE document_id = $1 AND shared_with_user_id = $2 AND revoked_at IS NULL
       ORDER BY created_at DESC LIMIT 1`,
      [documentId, userId]
    );
    return (res.rows[0] as ShareRecord | undefined) ?? null;
  }

  async getShareByToken(shareToken: string): Promise<ShareRecord | null> {
    const res = await this.pool.query(
      'SELECT id, document_id, owner_id, shared_with_user_id, permission, share_token, created_at, revoked_at FROM shares WHERE share_token = $1',
      [shareToken]
    );
    return (res.rows[0] as ShareRecord | undefined) ?? null;
  }

  async getShareById(shareId: string): Promise<ShareRecord | null> {
    const res = await this.pool.query(
      'SELECT id, document_id, owner_id, shared_with_user_id, permission, share_token, created_at, revoked_at FROM shares WHERE id = $1',
      [shareId]
    );
    return (res.rows[0] as ShareRecord | undefined) ?? null;
  }

  async listSharesForDocument(documentId: string): Promise<ShareWithRecipient[]> {
    const res = await this.pool.query(
      `SELECT s.id, s.document_id, s.shared_with_user_id,
              u.email AS recipient_email, u.name AS recipient_name,
              s.permission, s.share_token, s.created_at, s.revoked_at
       FROM shares s
       JOIN users u ON u.id = s.shared_with_user_id
       WHERE s.document_id = $1
       ORDER BY (s.revoked_at IS NOT NULL) ASC, s.created_at DESC`,
      [documentId]
    );
    return res.rows as ShareWithRecipient[];
  }

  async revokeShare(shareId: string, documentId: string): Promise<ShareRecord | null> {
    const now = new Date().toISOString();
    const res = await this.pool.query(
      `UPDATE shares SET revoked_at = $1
       WHERE id = $2 AND document_id = $3 AND revoked_at IS NULL
       RETURNING id, document_id, owner_id, shared_with_user_id, permission, share_token, created_at, revoked_at`,
      [now, shareId, documentId]
    );
    return (res.rows[0] as ShareRecord | undefined) ?? null;
  }

  async appendAuditLog(input: AppendAuditInput): Promise<AuditLogEntry> {
    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(90210)');
      const lastRes = await client.query('SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1');
      const prevHash: string = lastRes.rows[0]?.entry_hash ?? 'GENESIS';
      const entryHash = computeAuditEntryHash({
        id,
        prevHash,
        actorId: input.actorId,
        actorEmail: input.actorEmail,
        action: input.action,
        documentId: input.documentId ?? null,
        documentTitle: input.documentTitle ?? null,
        documentOwnerId: input.documentOwnerId ?? null,
        targetUserEmail: input.targetUserEmail ?? null,
        permission: input.permission ?? null,
        ipAddress: input.ipAddress ?? null,
        userAgent: input.userAgent ?? null,
        details: input.details ?? null,
        createdAt,
      });

      const insRes = await client.query(
        `INSERT INTO audit_logs (
          id, actor_id, actor_email, action, document_id, document_title,
          document_owner_id, target_user_email, permission, ip_address,
          user_agent, details, prev_hash, entry_hash, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
        RETURNING seq`,
        [
          id,
          input.actorId,
          input.actorEmail,
          input.action,
          input.documentId ?? null,
          input.documentTitle ?? null,
          input.documentOwnerId ?? null,
          input.targetUserEmail ?? null,
          input.permission ?? null,
          input.ipAddress ?? null,
          input.userAgent ?? null,
          input.details ?? null,
          prevHash,
          entryHash,
          createdAt,
        ]
      );
      await client.query('COMMIT');
      return {
        seq: Number(insRes.rows[0].seq),
        id,
        actor_id: input.actorId,
        actor_email: input.actorEmail,
        action: input.action,
        document_id: input.documentId ?? null,
        document_title: input.documentTitle ?? null,
        document_owner_id: input.documentOwnerId ?? null,
        target_user_email: input.targetUserEmail ?? null,
        permission: input.permission ?? null,
        ip_address: input.ipAddress ?? null,
        user_agent: input.userAgent ?? null,
        details: input.details ?? null,
        prev_hash: prevHash,
        entry_hash: entryHash,
        created_at: createdAt,
      };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async listAuditLogsForAdmin(filters?: {
    documentId?: string;
    action?: string;
    limit?: number;
  }): Promise<AuditLogEntry[]> {
    const clauses: string[] = [];
    const params: Array<string | number> = [];
    let idx = 1;
    if (filters?.documentId) {
      clauses.push(`document_id = $${idx++}`);
      params.push(filters.documentId);
    }
    if (filters?.action) {
      clauses.push(`action = $${idx++}`);
      params.push(filters.action);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(filters?.limit ?? 200, 1), 500);
    params.push(limit);

    const res = await this.pool.query(
      `SELECT * FROM audit_logs ${where} ORDER BY seq DESC LIMIT $${idx}`,
      params
    );
    return res.rows.map((r) => ({ ...r, seq: Number(r.seq) }));
  }

  async listAuditLogsForOwner(
    ownerId: string,
    filters?: { documentId?: string; action?: string; limit?: number }
  ): Promise<AuditLogEntry[]> {
    const clauses: string[] = ['(document_owner_id = $1 OR (document_id IS NULL AND actor_id = $2))'];
    const params: Array<string | number> = [ownerId, ownerId];
    let idx = 3;
    if (filters?.documentId) {
      clauses.push(`document_id = $${idx++}`);
      params.push(filters.documentId);
    }
    if (filters?.action) {
      clauses.push(`action = $${idx++}`);
      params.push(filters.action);
    }
    const limit = Math.min(Math.max(filters?.limit ?? 200, 1), 500);
    params.push(limit);

    const res = await this.pool.query(
      `SELECT * FROM audit_logs WHERE ${clauses.join(' AND ')} ORDER BY seq DESC LIMIT $${idx}`,
      params
    );
    return res.rows.map((r) => ({ ...r, seq: Number(r.seq) }));
  }

  async verifyAuditChain(): Promise<AuditVerificationResult> {
    const res = await this.pool.query('SELECT * FROM audit_logs ORDER BY seq ASC');
    const rows = res.rows as AuditLogEntry[];
    let expectedPrev = 'GENESIS';
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return {
          valid: false,
          totalEntries: rows.length,
          brokenAtSeq: Number(row.seq),
          brokenEntryId: row.id,
          reason: `Chain link mismatch at sequence ${row.seq}`,
          checkedAt: new Date().toISOString(),
        };
      }
      const recomputed = computeAuditEntryHash({
        id: row.id,
        prevHash: row.prev_hash,
        actorId: row.actor_id,
        actorEmail: row.actor_email,
        action: row.action,
        documentId: row.document_id,
        documentTitle: row.document_title,
        documentOwnerId: row.document_owner_id,
        targetUserEmail: row.target_user_email,
        permission: row.permission,
        ipAddress: row.ip_address,
        userAgent: row.user_agent,
        details: row.details,
        createdAt: row.created_at,
      });
      if (recomputed !== row.entry_hash) {
        return {
          valid: false,
          totalEntries: rows.length,
          brokenAtSeq: Number(row.seq),
          brokenEntryId: row.id,
          reason: `Payload hash mismatch at sequence ${row.seq}`,
          checkedAt: new Date().toISOString(),
        };
      }
      expectedPrev = row.entry_hash;
    }

    return {
      valid: true,
      totalEntries: rows.length,
      brokenAtSeq: null,
      brokenEntryId: null,
      reason: null,
      checkedAt: new Date().toISOString(),
    };
  }
}

export function createDatabase(options?: { sqlitePath?: string; databaseUrl?: string }): TrustVaultDb {
  const pgUrl =
    options?.databaseUrl ??
    process.env.DATABASE_URL ??
    process.env.POSTGRES_URL ??
    process.env.DATABASE_URL_UNPOOLED;
  if (pgUrl && pgUrl.trim().length > 0) {
    return new PostgresTrustVaultDb(pgUrl.trim());
  }
  if (process.env.VERCEL && !options?.sqlitePath) {
    throw new Error(
      'DATABASE_URL is not configured in Vercel. Connect a Neon/PostgreSQL database in Vercel Storage and redeploy.'
    );
  }
  const sqlitePath =
    options?.sqlitePath ??
    (process.env.SQLITE_PATH && process.env.SQLITE_PATH.trim().length > 0
      ? process.env.SQLITE_PATH.trim()
      : path.resolve(process.cwd(), 'data/trustvault.db'));
  return new SqliteTrustVaultDb(sqlitePath);
}
