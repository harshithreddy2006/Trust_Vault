import type {
  AuditEntry,
  AuditVerification,
  OwnedDocument,
  ShareItem,
  SharePermission,
  SharedDocument,
  User,
} from './types';

// Session token is held strictly in React/JS memory (never localStorage or sessionStorage).
// HttpOnly cookie handles persistence across page reloads seamlessly.
let inMemoryToken: string | null = null;

export function setAuthToken(token: string | null): void {
  inMemoryToken = token;
}

function buildHeaders(extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'TrustVault',
    ...extra,
  };
  if (inMemoryToken) {
    headers['Authorization'] = `Bearer ${inMemoryToken}`;
  }
  return headers;
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    credentials: 'include',
    headers: buildHeaders(init?.headers as Record<string, string> | undefined),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data as T;
}

export async function getSessionMe(): Promise<{
  user: User;
  adminCount: number;
  requiresBootstrapSecret: boolean;
}> {
  return requestJson('/api/auth/me');
}

export async function registerAccount(input: {
  name: string;
  email: string;
  password: string;
}): Promise<{ user: User; token: string }> {
  const res = await requestJson<{ user: User; token: string }>('/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  });
  setAuthToken(res.token);
  return res;
}

export async function loginAccount(input: {
  email: string;
  password: string;
}): Promise<{ user: User; token: string }> {
  const res = await requestJson<{ user: User; token: string }>('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  });
  setAuthToken(res.token);
  return res;
}

export async function logoutAccount(): Promise<void> {
  try {
    await requestJson('/api/auth/logout', { method: 'POST' });
  } finally {
    setAuthToken(null);
  }
}

export async function claimAdminRole(secret?: string): Promise<{ user: User }> {
  return requestJson('/api/admin/claim', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ secret: secret ?? '' }),
  });
}

export async function listDocuments(): Promise<{
  owned: OwnedDocument[];
  sharedWithMe: SharedDocument[];
}> {
  return requestJson('/api/documents');
}

export async function uploadDocument(file: File, title?: string): Promise<{ document: OwnedDocument }> {
  const form = new FormData();
  form.append('file', file);
  if (title && title.trim()) {
    form.append('title', title.trim());
  }
  const res = await fetch('/api/documents', {
    method: 'POST',
    credentials: 'include',
    headers: buildHeaders(),
    body: form,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Upload failed (${res.status})`);
  }
  return data;
}

export async function deleteDocument(documentId: string): Promise<void> {
  await requestJson(`/api/documents/${encodeURIComponent(documentId)}`, {
    method: 'DELETE',
  });
}

export async function listDocumentShares(documentId: string): Promise<{ shares: ShareItem[] }> {
  return requestJson(`/api/documents/${encodeURIComponent(documentId)}/shares`);
}

export async function createDocumentShare(
  documentId: string,
  email: string,
  permission: SharePermission
): Promise<{ share: ShareItem }> {
  return requestJson(`/api/documents/${encodeURIComponent(documentId)}/shares`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, permission }),
  });
}

export async function revokeDocumentShare(documentId: string, shareId: string): Promise<void> {
  await requestJson(
    `/api/documents/${encodeURIComponent(documentId)}/shares/${encodeURIComponent(shareId)}`,
    { method: 'DELETE' }
  );
}

export async function resolveShareToken(token: string): Promise<{
  document: OwnedDocument;
  permission: SharePermission;
}> {
  return requestJson(`/api/share/${encodeURIComponent(token)}`);
}

export async function fetchDocumentContent(
  url: string
): Promise<{ blob: Blob; contentType: string; filename: string }> {
  const res = await fetch(url, {
    credentials: 'include',
    headers: buildHeaders(),
    cache: 'no-store',
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || `Access refused (${res.status})`);
  }
  const contentType = res.headers.get('Content-Type') || 'application/octet-stream';
  const disp = res.headers.get('Content-Disposition') || '';
  const match = disp.match(/filename="([^"]+)"/);
  const filename = match ? match[1] : 'document';
  const blob = await res.blob();
  return { blob, contentType, filename };
}

export async function listAuditLogs(filters?: {
  documentId?: string;
  action?: string;
}): Promise<{ logs: AuditEntry[] }> {
  const params = new URLSearchParams();
  if (filters?.documentId) params.set('documentId', filters.documentId);
  if (filters?.action) params.set('action', filters.action);
  const qs = params.toString();
  return requestJson(`/api/audit-logs${qs ? `?${qs}` : ''}`);
}

export async function verifyAuditChain(): Promise<{ verification: AuditVerification }> {
  return requestJson('/api/audit-logs/verify');
}
