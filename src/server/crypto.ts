import crypto from 'node:crypto';

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64, {
    N: 16384,
    r: 8,
    p: 1,
  });
  return `scrypt:${salt}:${derived.toString('hex')}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    return false;
  }
  const [, salt, expectedHex] = parts;
  if (!salt || !expectedHex) {
    return false;
  }
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const actualBuf = crypto.scryptSync(password, salt, 64, {
    N: 16384,
    r: 8,
    p: 1,
  });
  if (expectedBuf.length !== actualBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

export function generateOpaqueToken(byteLength = 32): string {
  return crypto.randomBytes(byteLength).toString('hex');
}

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function sha256Buffer(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export interface AuditHashPayload {
  id: string;
  prevHash: string;
  actorId: string | null;
  actorEmail: string;
  action: string;
  documentId: string | null;
  documentTitle: string | null;
  documentOwnerId: string | null;
  targetUserEmail: string | null;
  permission: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  details: string | null;
  createdAt: string;
}

export function computeAuditEntryHash(payload: AuditHashPayload): string {
  const canonical = JSON.stringify([
    payload.id,
    payload.prevHash,
    payload.actorId ?? null,
    payload.actorEmail,
    payload.action,
    payload.documentId ?? null,
    payload.documentTitle ?? null,
    payload.documentOwnerId ?? null,
    payload.targetUserEmail ?? null,
    payload.permission ?? null,
    payload.ipAddress ?? null,
    payload.userAgent ?? null,
    payload.details ?? null,
    payload.createdAt,
  ]);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}
