export type UserRole = 'user' | 'admin';

export type SharePermission = 'view' | 'download';

export type AuditAction =
  | 'REGISTER'
  | 'LOGIN'
  | 'LOGOUT'
  | 'ADMIN_CLAIM'
  | 'UPLOAD'
  | 'VIEW'
  | 'DOWNLOAD'
  | 'SHARE'
  | 'REVOKE'
  | 'DELETE'
  | 'ACCESS_DENIED';

export interface UserRecord {
  id: string;
  email: string;
  name: string;
  password_hash: string;
  role: UserRole;
  created_at: string;
}

export interface PublicUser {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  created_at: string;
}

export interface SessionRecord {
  id: string;
  user_id: string;
  token_hash: string;
  created_at: string;
  expires_at: string;
}

export interface DocumentRecord {
  id: string;
  owner_id: string;
  title: string;
  original_filename: string;
  mime_type: string;
  size_bytes: number;
  sha256_hash: string;
  content_blob: Buffer;
  created_at: string;
}

export interface DocumentSummary {
  id: string;
  owner_id: string;
  owner_email: string;
  owner_name: string;
  title: string;
  original_filename: string;
  mime_type: string;
  size_bytes: number;
  sha256_hash: string;
  created_at: string;
  share_count?: number;
}

export interface SharedDocumentSummary {
  id: string;
  share_id: string;
  share_token: string;
  permission: SharePermission;
  shared_at: string;
  owner_id: string;
  owner_email: string;
  owner_name: string;
  title: string;
  original_filename: string;
  mime_type: string;
  size_bytes: number;
  sha256_hash: string;
  created_at: string;
}

export interface ShareRecord {
  id: string;
  document_id: string;
  owner_id: string;
  shared_with_user_id: string;
  permission: SharePermission;
  share_token: string;
  created_at: string;
  revoked_at: string | null;
}

export interface ShareWithRecipient {
  id: string;
  document_id: string;
  shared_with_user_id: string;
  recipient_email: string;
  recipient_name: string;
  permission: SharePermission;
  share_token: string;
  created_at: string;
  revoked_at: string | null;
}

export interface AuditLogEntry {
  seq: number;
  id: string;
  actor_id: string | null;
  actor_email: string;
  action: AuditAction;
  document_id: string | null;
  document_title: string | null;
  document_owner_id: string | null;
  target_user_email: string | null;
  permission: string | null;
  ip_address: string | null;
  user_agent: string | null;
  details: string | null;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  totalEntries: number;
  brokenAtSeq: number | null;
  brokenEntryId: string | null;
  reason: string | null;
  checkedAt: string;
}
