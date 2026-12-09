export type UserRole = 'user' | 'admin';
export type SharePermission = 'view' | 'download';

export interface User {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  created_at: string;
}

export interface OwnedDocument {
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
  share_count: number;
}

export interface SharedDocument {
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

export interface ShareItem {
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

export interface AuditEntry {
  seq: number;
  id: string;
  actor_id: string | null;
  actor_email: string;
  action: string;
  document_id: string | null;
  document_title: string | null;
  document_owner_id: string | null;
  target_user_email: string | null;
  permission: string | null;
  ip_address: string | null;
  details: string | null;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface AuditVerification {
  valid: boolean;
  totalEntries: number;
  brokenAtSeq: number | null;
  brokenEntryId: string | null;
  reason: string | null;
  checkedAt: string;
}
