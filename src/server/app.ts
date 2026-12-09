import crypto from 'node:crypto';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import { generateOpaqueToken, hashPassword, hashToken, sha256Buffer, verifyPassword } from './crypto.ts';
import type { TrustVaultDb } from './db.ts';
import type { PublicUser, SharePermission } from './types.ts';

const SESSION_COOKIE_NAME = 'tv_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB

interface AuthenticatedRequest extends Request {
  authUser?: PublicUser;
  authTokenHash?: string;
  authSource?: 'bearer' | 'cookie';
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  const pairs = cookieHeader.split(';');
  for (const pair of pairs) {
    const idx = pair.indexOf('=');
    if (idx === -1) continue;
    const key = pair.slice(0, idx).trim();
    const val = pair.slice(idx + 1).trim();
    if (key) {
      result[key] = decodeURIComponent(val);
    }
  }
  return result;
}

function sanitizeFilename(raw: string): string {
  const base = path.basename(raw || 'document.bin').replace(/[\r\n\0"\\]/g, '_').trim();
  return base.length > 0 ? base.slice(0, 180) : 'document.bin';
}

function isValidEmail(email: string): boolean {
  if (typeof email !== 'string') return false;
  const trimmed = email.trim();
  if (trimmed.length < 3 || trimmed.length > 254) return false;
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed);
}

function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.length > 0) {
    return forwarded.split(',')[0].trim();
  }
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function setSessionCookie(req: Request, res: Response, token: string): void {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const maxAge = Math.floor(SESSION_TTL_MS / 1000);
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    `Max-Age=${maxAge}`,
    'HttpOnly',
  ];
  if (isHttps) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req: Request, res: Response): void {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const parts = [`${SESSION_COOKIE_NAME}=`, 'Path=/', 'Max-Age=0', 'HttpOnly'];
  if (isHttps) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function verifyCookieMutationOrigin(req: AuthenticatedRequest): boolean {
  if (req.authSource !== 'cookie') return true;
  if (req.headers['x-requested-with'] === 'TrustVault') return true;
  const origin = req.headers.origin;
  const host = (req.headers['x-forwarded-host'] as string | undefined) || req.headers.host;
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      return originHost === host;
    } catch {
      return false;
    }
  }
  return false;
}

export function createApp(db: TrustVaultDb): express.Express {
  const app = express();
  app.set('trust proxy', 1);

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: MAX_UPLOAD_BYTES,
      files: 1,
    },
  });

  app.use(express.json({ limit: '1mb' }));

  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  // Ensure DB is initialized lazily (essential for serverless / Vercel cold starts)
  app.use('/api', async (_req: Request, res: Response, next: NextFunction) => {
    try {
      await db.init();
      next();
    } catch (err) {
      console.error('Database initialization failed:', err);
      res.status(503).json({ error: 'Database unavailable' });
    }
  });

  async function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const authHeader = req.headers.authorization;
      let rawToken: string | undefined;
      let source: 'bearer' | 'cookie' = 'bearer';

      if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
        rawToken = authHeader.slice(7).trim();
        source = 'bearer';
      } else {
        const cookies = parseCookies(req.headers.cookie);
        if (cookies[SESSION_COOKIE_NAME]) {
          rawToken = cookies[SESSION_COOKIE_NAME];
          source = 'cookie';
        }
      }

      if (!rawToken) {
        res.status(401).json({ error: 'Authentication required' });
        return;
      }

      const tokenHash = hashToken(rawToken);
      const found = await db.getSessionWithUser(tokenHash);
      if (!found) {
        clearSessionCookie(req, res);
        res.status(401).json({ error: 'Invalid or expired session' });
        return;
      }

      req.authUser = found.user;
      req.authTokenHash = tokenHash;
      req.authSource = source;

      if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && !verifyCookieMutationOrigin(req)) {
        res.status(403).json({ error: 'Cross-origin state mutation blocked' });
        return;
      }

      next();
    } catch (err) {
      next(err);
    }
  }

  // Health endpoint (no sensitive internals)
  app.get('/api/health', async (_req: Request, res: Response) => {
    res.json({ ok: true });
  });

  // --- Authentication Endpoints ---
  app.post('/api/auth/register', async (req: Request, res: Response) => {
    const { email, name, password } = req.body ?? {};
    if (!isValidEmail(email)) {
      res.status(400).json({ error: 'Please provide a valid email address' });
      return;
    }
    if (typeof name !== 'string' || name.trim().length < 1 || name.trim().length > 100) {
      res.status(400).json({ error: 'Name must be between 1 and 100 characters' });
      return;
    }
    if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
      res.status(400).json({ error: 'Password must be between 8 and 128 characters' });
      return;
    }

    const normalizedEmail = email.trim().toLowerCase();
    const existing = await db.getUserByEmail(normalizedEmail);
    if (existing) {
      res.status(409).json({ error: 'An account with this email already exists' });
      return;
    }

    const userId = crypto.randomUUID();
    const passwordHash = hashPassword(password);
    const user = await db.createUser({
      id: userId,
      email: normalizedEmail,
      name: name.trim(),
      passwordHash,
      role: 'user', // Never allow client-supplied roles on registration
    });

    const rawToken = generateOpaqueToken(32);
    const tokenHash = hashToken(rawToken);
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();
    await db.createSession({
      id: crypto.randomUUID(),
      userId: user.id,
      tokenHash,
      expiresAt,
    });

    await db.appendAuditLog({
      actorId: user.id,
      actorEmail: user.email,
      action: 'REGISTER',
      ipAddress: getClientIp(req),
      userAgent: req.headers['user-agent'] ?? null,
      details: 'Account registered',
    });

    setSessionCookie(req, res, rawToken);
    res.status(201).json({ user, token: rawToken });
  });

  app.post('/api/auth/login', async (req: Request, res: Response) => {
    const { email, password } = req.body ?? {};
    if (!isValidEmail(email) || typeof password !== 'string' || password.length === 0) {
      res.status(400).json({ error: 'Email and password are required' });
      return;
    }

    const normalizedEmail = email.trim().toLowerCase();
    const userRecord = await db.getUserByEmail(normalizedEmail);
    if (!userRecord || !verifyPassword(password, userRecord.password_hash)) {
      await db.appendAuditLog({
        actorId: userRecord?.id ?? null,
        actorEmail: normalizedEmail,
        action: 'ACCESS_DENIED',
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: 'Invalid login credentials',
      });
      res.status(401).json({ error: 'Invalid email or password' });
      return;
    }

    const rawToken = generateOpaqueToken(32);
    const tokenHash = hashToken(rawToken);
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();
    await db.createSession({
      id: crypto.randomUUID(),
      userId: userRecord.id,
      tokenHash,
      expiresAt,
    });

    const user: PublicUser = {
      id: userRecord.id,
      email: userRecord.email,
      name: userRecord.name,
      role: userRecord.role,
      created_at: userRecord.created_at,
    };

    await db.appendAuditLog({
      actorId: user.id,
      actorEmail: user.email,
      action: 'LOGIN',
      ipAddress: getClientIp(req),
      userAgent: req.headers['user-agent'] ?? null,
      details: 'Server-side session issued',
    });

    setSessionCookie(req, res, rawToken);
    res.json({ user, token: rawToken });
  });

  app.post('/api/auth/logout', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    if (req.authTokenHash) {
      await db.deleteSessionByTokenHash(req.authTokenHash);
    }
    await db.appendAuditLog({
      actorId: user.id,
      actorEmail: user.email,
      action: 'LOGOUT',
      ipAddress: getClientIp(req),
      userAgent: req.headers['user-agent'] ?? null,
      details: 'Session terminated',
    });
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  app.get('/api/auth/me', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const adminCount = await db.countAdmins();
    const hasSecretConfigured = Boolean(
      process.env.ADMIN_BOOTSTRAP_SECRET && process.env.ADMIN_BOOTSTRAP_SECRET.trim().length > 0
    );
    res.json({
      user: req.authUser,
      adminCount,
      requiresBootstrapSecret: hasSecretConfigured,
    });
  });

  app.post('/api/admin/claim', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    if (user.role === 'admin') {
      res.json({ user });
      return;
    }

    const configuredSecret = process.env.ADMIN_BOOTSTRAP_SECRET?.trim() ?? '';
    if (configuredSecret.length > 0) {
      const provided = typeof req.body?.secret === 'string' ? req.body.secret : '';
      const a = Buffer.from(provided, 'utf8');
      const b = Buffer.from(configuredSecret, 'utf8');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        await db.appendAuditLog({
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          ipAddress: getClientIp(req),
          userAgent: req.headers['user-agent'] ?? null,
          details: 'Invalid admin bootstrap secret',
        });
        res.status(403).json({ error: 'Invalid admin claim secret' });
        return;
      }
      const promoted = await db.promoteUserToAdmin(user.id);
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ADMIN_CLAIM',
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: 'Admin role claimed with server secret',
      });
      res.json({ user: promoted });
      return;
    }

    // One-time first-run bootstrap when ADMIN_BOOTSTRAP_SECRET is unset and 0 admins exist
    const result = await db.promoteFirstAdminIfNone(user.id);
    if (!result.promoted) {
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ACCESS_DENIED',
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: 'Admin claim refused because an admin already exists',
      });
      res.status(403).json({
        error: 'An administrator already exists. Configure ADMIN_BOOTSTRAP_SECRET to elevate additional accounts.',
      });
      return;
    }

    await db.appendAuditLog({
      actorId: user.id,
      actorEmail: user.email,
      action: 'ADMIN_CLAIM',
      ipAddress: getClientIp(req),
      userAgent: req.headers['user-agent'] ?? null,
      details: 'Initial workspace administrator claimed',
    });
    res.json({ user: result.user });
  });

  // --- Document Routes ---
  app.post(
    '/api/documents',
    requireAuth,
    (req: Request, res: Response, next: NextFunction) => {
      upload.single('file')(req, res, (err: unknown) => {
        if (err instanceof multer.MulterError) {
          if (err.code === 'LIMIT_FILE_SIZE') {
            res.status(413).json({ error: 'File exceeds maximum 10 MB limit' });
            return;
          }
          res.status(400).json({ error: err.message });
          return;
        }
        if (err) {
          res.status(400).json({ error: 'File upload failed' });
          return;
        }
        next();
      });
    },
    async (req: AuthenticatedRequest, res: Response) => {
      const user = req.authUser!;
      const file = req.file;
      if (!file || !file.buffer || file.size === 0) {
        res.status(400).json({ error: 'A non-empty file is required' });
        return;
      }

      const safeFilename = sanitizeFilename(file.originalname);
      const rawTitle = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
      const title = (rawTitle.length > 0 ? rawTitle : safeFilename).slice(0, 160);
      const mimeType = file.mimetype || 'application/octet-stream';
      const sha256Hash = sha256Buffer(file.buffer);
      const docId = crypto.randomUUID();

      const summary = await db.createDocument({
        id: docId,
        ownerId: user.id,
        title,
        originalFilename: safeFilename,
        mimeType,
        sizeBytes: file.size,
        sha256Hash,
        contentBlob: file.buffer,
      });

      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'UPLOAD',
        documentId: summary.id,
        documentTitle: summary.title,
        documentOwnerId: user.id,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: `Uploaded ${safeFilename} (${file.size} bytes, sha256:${sha256Hash.slice(0, 12)})`,
      });

      res.status(201).json({ document: summary });
    }
  );

  app.get('/api/documents', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const [owned, sharedWithMe] = await Promise.all([
      db.listOwnedDocuments(user.id),
      db.listSharedDocuments(user.id),
    ]);
    res.json({ owned, sharedWithMe });
  });

  app.get('/api/documents/:id', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const docId = String(req.params.id);
    const summary = await db.getDocumentSummaryById(docId);
    if (!summary) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    const isOwner = summary.owner_id === user.id;
    const share = isOwner ? null : await db.getActiveShareForUser(docId, user.id);

    if (!isOwner && !share) {
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ACCESS_DENIED',
        documentId: summary.id,
        documentTitle: summary.title,
        documentOwnerId: summary.owner_id,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: 'Unauthorized metadata access attempted',
      });
      res.status(403).json({ error: 'Access denied: you do not have permission to access this document' });
      return;
    }

    res.json({
      document: summary,
      permission: isOwner ? 'owner' : share!.permission,
    });
  });

  app.get('/api/documents/:id/view', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const docId = String(req.params.id);
    const doc = await db.getDocumentById(docId);
    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    const isOwner = doc.owner_id === user.id;
    const share = isOwner ? null : await db.getActiveShareForUser(docId, user.id);

    if (!isOwner && !share) {
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ACCESS_DENIED',
        documentId: doc.id,
        documentTitle: doc.title,
        documentOwnerId: doc.owner_id,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: 'Unauthorized view attempted',
      });
      res.status(403).json({ error: 'Access denied: document is not shared with you' });
      return;
    }

    await db.appendAuditLog({
      actorId: user.id,
      actorEmail: user.email,
      action: 'VIEW',
      documentId: doc.id,
      documentTitle: doc.title,
      documentOwnerId: doc.owner_id,
      permission: isOwner ? 'owner' : share!.permission,
      ipAddress: getClientIp(req),
      userAgent: req.headers['user-agent'] ?? null,
      details: 'Document viewed inline',
    });

    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
    res.setHeader('Content-Disposition', `inline; filename="${doc.original_filename}"`);
    res.send(doc.content_blob);
  });

  app.get('/api/documents/:id/download', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const docId = String(req.params.id);
    const doc = await db.getDocumentById(docId);
    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    const isOwner = doc.owner_id === user.id;
    const share = isOwner ? null : await db.getActiveShareForUser(docId, user.id);

    if (!isOwner && !share) {
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ACCESS_DENIED',
        documentId: doc.id,
        documentTitle: doc.title,
        documentOwnerId: doc.owner_id,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: 'Unauthorized download attempted',
      });
      res.status(403).json({ error: 'Access denied: document is not shared with you' });
      return;
    }

    if (!isOwner && share!.permission !== 'download') {
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ACCESS_DENIED',
        documentId: doc.id,
        documentTitle: doc.title,
        documentOwnerId: doc.owner_id,
        permission: share!.permission,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: 'Download blocked: user holds view-only permission',
      });
      res.status(403).json({ error: 'Download forbidden: you only have view permission' });
      return;
    }

    await db.appendAuditLog({
      actorId: user.id,
      actorEmail: user.email,
      action: 'DOWNLOAD',
      documentId: doc.id,
      documentTitle: doc.title,
      documentOwnerId: doc.owner_id,
      permission: isOwner ? 'owner' : share!.permission,
      ipAddress: getClientIp(req),
      userAgent: req.headers['user-agent'] ?? null,
      details: 'Document downloaded',
    });

    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${doc.original_filename}"`);
    res.send(doc.content_blob);
  });

  app.delete('/api/documents/:id', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const docId = String(req.params.id);
    const doc = await db.getDocumentSummaryById(docId);
    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    if (doc.owner_id !== user.id && user.role !== 'admin') {
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ACCESS_DENIED',
        documentId: doc.id,
        documentTitle: doc.title,
        documentOwnerId: doc.owner_id,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: 'Non-owner attempted to delete document',
      });
      res.status(403).json({ error: 'Only the document owner or an admin can delete this document' });
      return;
    }

    await db.appendAuditLog({
      actorId: user.id,
      actorEmail: user.email,
      action: 'DELETE',
      documentId: doc.id,
      documentTitle: doc.title,
      documentOwnerId: doc.owner_id,
      ipAddress: getClientIp(req),
      userAgent: req.headers['user-agent'] ?? null,
      details: 'Document permanently deleted by authorized actor',
    });

    await db.deleteDocument(doc.id);
    res.json({ deleted: true, id: doc.id });
  });

  // --- Sharing & Revocation Routes (Owners/Admins Only) ---
  app.get('/api/documents/:id/shares', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const docId = String(req.params.id);
    const doc = await db.getDocumentSummaryById(docId);
    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    if (doc.owner_id !== user.id && user.role !== 'admin') {
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ACCESS_DENIED',
        documentId: doc.id,
        documentTitle: doc.title,
        documentOwnerId: doc.owner_id,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: 'Non-owner attempted to list share recipients',
      });
      res.status(403).json({ error: 'Only the document owner or an admin can manage sharing' });
      return;
    }

    const shares = await db.listSharesForDocument(doc.id);
    res.json({ shares });
  });

  app.post('/api/documents/:id/shares', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const docId = String(req.params.id);
    const doc = await db.getDocumentSummaryById(docId);
    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    if (doc.owner_id !== user.id && user.role !== 'admin') {
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ACCESS_DENIED',
        documentId: doc.id,
        documentTitle: doc.title,
        documentOwnerId: doc.owner_id,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: 'Non-owner attempted to share document',
      });
      res.status(403).json({ error: 'Only the document owner or an admin can share this document' });
      return;
    }

    const { email, permission } = req.body ?? {};
    if (!isValidEmail(email)) {
      res.status(400).json({ error: 'Valid recipient email is required' });
      return;
    }
    if (permission !== 'view' && permission !== 'download') {
      res.status(400).json({ error: 'Permission must be "view" or "download"' });
      return;
    }

    const recipient = await db.getUserByEmail(email);
    if (!recipient) {
      res.status(404).json({ error: 'No registered user found with that email address' });
      return;
    }
    if (recipient.id === doc.owner_id) {
      res.status(400).json({ error: 'The document owner already has full access' });
      return;
    }

    const share = await db.createOrReplaceShare({
      id: crypto.randomUUID(),
      documentId: doc.id,
      ownerId: doc.owner_id,
      sharedWithUserId: recipient.id,
      permission: permission as SharePermission,
      shareToken: generateOpaqueToken(24),
    });

    await db.appendAuditLog({
      actorId: user.id,
      actorEmail: user.email,
      action: 'SHARE',
      documentId: doc.id,
      documentTitle: doc.title,
      documentOwnerId: doc.owner_id,
      targetUserEmail: recipient.email,
      permission,
      ipAddress: getClientIp(req),
      userAgent: req.headers['user-agent'] ?? null,
      details: `Granted ${permission} access to ${recipient.email}`,
    });

    res.status(201).json({
      share: {
        ...share,
        recipient_email: recipient.email,
        recipient_name: recipient.name,
      },
    });
  });

  app.delete(
    '/api/documents/:id/shares/:shareId',
    requireAuth,
    async (req: AuthenticatedRequest, res: Response) => {
      const user = req.authUser!;
      const docId = String(req.params.id);
      const shareId = String(req.params.shareId);
      const doc = await db.getDocumentSummaryById(docId);
      if (!doc) {
        res.status(404).json({ error: 'Document not found' });
        return;
      }

      if (doc.owner_id !== user.id && user.role !== 'admin') {
        await db.appendAuditLog({
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          documentId: doc.id,
          documentTitle: doc.title,
          documentOwnerId: doc.owner_id,
          ipAddress: getClientIp(req),
          userAgent: req.headers['user-agent'] ?? null,
          details: 'Non-owner attempted to revoke share',
        });
        res.status(403).json({ error: 'Only the document owner or an admin can revoke access' });
        return;
      }

      const revoked = await db.revokeShare(shareId, doc.id);
      if (!revoked) {
        res.status(404).json({ error: 'Active share record not found' });
        return;
      }

      const targetUser = await db.getUserById(revoked.shared_with_user_id);

      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'REVOKE',
        documentId: doc.id,
        documentTitle: doc.title,
        documentOwnerId: doc.owner_id,
        targetUserEmail: targetUser?.email ?? revoked.shared_with_user_id,
        permission: revoked.permission,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: `Revoked ${revoked.permission} access for ${targetUser?.email ?? revoked.shared_with_user_id}`,
      });

      res.json({ revoked: true, share: revoked });
    }
  );

  // --- Share Token Endpoints (Enforces User Identity + Non-Revoked Status + Permission Level) ---
  app.get('/api/share/:token', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const token = String(req.params.token);
    const share = await db.getShareByToken(token);

    if (!share || share.revoked_at !== null || share.shared_with_user_id !== user.id) {
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ACCESS_DENIED',
        documentId: share?.document_id ?? null,
        documentOwnerId: share?.owner_id ?? null,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: share?.revoked_at
          ? 'Attempted metadata access via revoked share token'
          : 'Unauthorized share token access',
      });
      res.status(403).json({ error: 'This share link is revoked or not authorized for your account' });
      return;
    }

    const summary = await db.getDocumentSummaryById(share.document_id);
    if (!summary) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    res.json({ document: summary, permission: share.permission });
  });

  app.get('/api/share/:token/view', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const token = String(req.params.token);
    const share = await db.getShareByToken(token);

    if (!share || share.revoked_at !== null || share.shared_with_user_id !== user.id) {
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ACCESS_DENIED',
        documentId: share?.document_id ?? null,
        documentOwnerId: share?.owner_id ?? null,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: share?.revoked_at
          ? 'Attempted view via revoked share token'
          : 'Unauthorized share token view attempt',
      });
      res.status(403).json({ error: 'Access denied: share link revoked or unauthorized' });
      return;
    }

    const doc = await db.getDocumentById(share.document_id);
    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    await db.appendAuditLog({
      actorId: user.id,
      actorEmail: user.email,
      action: 'VIEW',
      documentId: doc.id,
      documentTitle: doc.title,
      documentOwnerId: doc.owner_id,
      permission: share.permission,
      ipAddress: getClientIp(req),
      userAgent: req.headers['user-agent'] ?? null,
      details: 'Document viewed via share link',
    });

    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
    res.setHeader('Content-Disposition', `inline; filename="${doc.original_filename}"`);
    res.send(doc.content_blob);
  });

  app.get('/api/share/:token/download', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const token = String(req.params.token);
    const share = await db.getShareByToken(token);

    if (!share || share.revoked_at !== null || share.shared_with_user_id !== user.id) {
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ACCESS_DENIED',
        documentId: share?.document_id ?? null,
        documentOwnerId: share?.owner_id ?? null,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: share?.revoked_at
          ? 'Attempted download via revoked share token'
          : 'Unauthorized share token download attempt',
      });
      res.status(403).json({ error: 'Access denied: share link revoked or unauthorized' });
      return;
    }

    if (share.permission !== 'download') {
      await db.appendAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        action: 'ACCESS_DENIED',
        documentId: share.document_id,
        documentOwnerId: share.owner_id,
        permission: share.permission,
        ipAddress: getClientIp(req),
        userAgent: req.headers['user-agent'] ?? null,
        details: 'Download via view-only share link blocked',
      });
      res.status(403).json({ error: 'Download forbidden: share link grants view-only permission' });
      return;
    }

    const doc = await db.getDocumentById(share.document_id);
    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    await db.appendAuditLog({
      actorId: user.id,
      actorEmail: user.email,
      action: 'DOWNLOAD',
      documentId: doc.id,
      documentTitle: doc.title,
      documentOwnerId: doc.owner_id,
      permission: share.permission,
      ipAddress: getClientIp(req),
      userAgent: req.headers['user-agent'] ?? null,
      details: 'Document downloaded via share link',
    });

    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${doc.original_filename}"`);
    res.send(doc.content_blob);
  });

  // --- Audit Trail Routes (Append-Only, Owner/Admin Scoped) ---
  app.get('/api/audit-logs', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.authUser!;
    const documentId = typeof req.query.documentId === 'string' && req.query.documentId ? req.query.documentId : undefined;
    const action = typeof req.query.action === 'string' && req.query.action ? req.query.action : undefined;
    const limit = typeof req.query.limit === 'string' ? Number(req.query.limit) : 200;

    if (documentId && user.role !== 'admin') {
      const doc = await db.getDocumentSummaryById(documentId);
      if (doc && doc.owner_id !== user.id) {
        res.status(403).json({ error: 'Only the document owner or an admin can inspect this document audit trail' });
        return;
      }
    }

    const logs =
      user.role === 'admin'
        ? await db.listAuditLogsForAdmin({ documentId, action, limit })
        : await db.listAuditLogsForOwner(user.id, { documentId, action, limit });

    res.json({ logs });
  });

  app.get('/api/audit-logs/verify', requireAuth, async (_req: AuthenticatedRequest, res: Response) => {
    const verification = await db.verifyAuditChain();
    res.json({ verification });
  });

  // Explicit 405 rejections for any mutation attempt on audit logs
  app.all('/api/audit-logs', (_req: Request, res: Response) => {
    res.status(405).json({ error: 'Audit trail is append-only and cannot be modified or deleted' });
  });
  app.all('/api/audit-logs/*', (_req: Request, res: Response) => {
    res.status(405).json({ error: 'Audit trail is append-only and cannot be modified or deleted' });
  });

  return app;
}
