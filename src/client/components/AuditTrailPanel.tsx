import React, { useEffect, useState } from 'react';
import { ShieldCheck, RefreshCw, AlertTriangle } from 'lucide-react';
import { listAuditLogs, verifyAuditChain } from '../api';
import type { AuditEntry, AuditVerification, OwnedDocument, User } from '../types';

interface AuditTrailPanelProps {
  user: User;
  ownedDocs: OwnedDocument[];
  refreshKey: number;
}

const ACTION_OPTIONS = [
  '',
  'UPLOAD',
  'SHARE',
  'REVOKE',
  'VIEW',
  'DOWNLOAD',
  'DELETE',
  'ACCESS_DENIED',
  'LOGIN',
  'REGISTER',
  'LOGOUT',
  'ADMIN_CLAIM',
];

function formatActionLabel(action: string): string {
  switch (action) {
    case 'ACCESS_DENIED':
      return 'Access Denied';
    case 'ADMIN_CLAIM':
      return 'Admin Claim';
    default:
      return action.charAt(0) + action.slice(1).toLowerCase();
  }
}

function getActionTextClass(action: string): string {
  switch (action) {
    case 'ACCESS_DENIED':
    case 'REVOKE':
    case 'DELETE':
      return 'text-red-700 font-medium';
    case 'SHARE':
    case 'UPLOAD':
      return 'text-blue-700 font-medium';
    case 'DOWNLOAD':
    case 'ADMIN_CLAIM':
      return 'text-emerald-700 font-medium';
    default:
      return 'text-slate-700 font-medium';
  }
}

export function AuditTrailPanel({ user, ownedDocs, refreshKey }: AuditTrailPanelProps) {
  const [logs, setLogs] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionFilter, setActionFilter] = useState('');
  const [docFilter, setDocFilter] = useState('');
  const [verification, setVerification] = useState<AuditVerification | null>(null);
  const [verifying, setVerifying] = useState(false);

  async function loadLogs() {
    setLoading(true);
    setError(null);
    try {
      const res = await listAuditLogs({
        action: actionFilter || undefined,
        documentId: docFilter || undefined,
      });
      setLogs(res.logs);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load audit trail');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadLogs();
  }, [actionFilter, docFilter, refreshKey]);

  async function handleVerifyChain() {
    setVerifying(true);
    setError(null);
    try {
      const res = await verifyAuditChain();
      setVerification(res.verification);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Chain verification failed');
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900">
            {user.role === 'admin' ? 'Workspace Audit Trail' : 'Document Audit Trail'}
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            {user.role === 'admin'
              ? 'Full append-only cryptographic log across all workspace documents and sessions.'
              : 'Append-only security record for documents you own and your session activity.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={handleVerifyChain}
            disabled={verifying}
            className="h-10 px-4 rounded-lg bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 disabled:opacity-60 inline-flex items-center gap-2 whitespace-nowrap shrink-0"
          >
            <ShieldCheck className="w-4 h-4" />
            <span>{verifying ? 'Verifying...' : 'Verify Hash Chain'}</span>
          </button>

          <button
            type="button"
            onClick={loadLogs}
            className="h-10 px-3.5 rounded-lg border border-slate-300 bg-white text-sm font-medium text-slate-700 hover:bg-slate-50 inline-flex items-center gap-2 whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-4 h-4" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {verification && (
        <div
          className={`p-4 rounded-lg border text-sm flex items-start gap-3 ${
            verification.valid
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-red-50 border-red-200 text-red-900'
          }`}
        >
          {verification.valid ? (
            <ShieldCheck className="w-5 h-5 text-emerald-700 shrink-0 mt-0.5" />
          ) : (
            <AlertTriangle className="w-5 h-5 text-red-700 shrink-0 mt-0.5" />
          )}
          <div className="space-y-0.5">
            <p className="font-semibold">
              {verification.valid
                ? `Hash chain verified across ${verification.totalEntries} sequential entries`
                : `Tampering detected at sequence #${verification.brokenAtSeq}`}
            </p>
            <p className="text-xs opacity-90 tabular-nums">
              {verification.valid
                ? `Checked at ${new Date(verification.checkedAt).toLocaleString()} · Every record matches its SHA-256 predecessor.`
                : verification.reason}
            </p>
          </div>
        </div>
      )}

      <div className="flex flex-col sm:flex-row gap-3">
        <select
          aria-label="Filter by action"
          value={actionFilter}
          onChange={(e) => setActionFilter(e.target.value)}
          className="h-10 px-3 rounded-lg border border-slate-300 bg-white text-sm text-slate-800 focus:outline-none focus:ring-2 focus:ring-slate-900"
        >
          <option value="">All Actions</option>
          {ACTION_OPTIONS.filter(Boolean).map((act) => (
            <option key={act} value={act}>
              {formatActionLabel(act)}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by document"
          value={docFilter}
          onChange={(e) => setDocFilter(e.target.value)}
          className="h-10 px-3 rounded-lg border border-slate-300 bg-white text-sm text-slate-800 focus:outline-none focus:ring-2 focus:ring-slate-900 sm:min-w-64"
        >
          <option value="">All Documents</option>
          {ownedDocs.map((d) => (
            <option key={d.id} value={d.id}>
              {d.title}
            </option>
          ))}
        </select>
      </div>

      {error && (
        <div role="alert" className="p-3 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800">
          {error}
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                <th className="py-3 px-4">Seq</th>
                <th className="py-3 px-4">Timestamp (UTC)</th>
                <th className="py-3 px-4">Action</th>
                <th className="py-3 px-4">Actor</th>
                <th className="py-3 px-4">Document</th>
                <th className="py-3 px-4">Details</th>
                <th className="py-3 px-4">Entry Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-sm">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-10 px-4 text-center text-slate-500">
                    Loading audit trail...
                  </td>
                </tr>
              ) : logs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 px-4 text-center text-slate-500">
                    No matching audit records found.
                  </td>
                </tr>
              ) : (
                logs.map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-4 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                      #{entry.seq}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
                      {new Date(entry.created_at).toISOString().replace('T', ' ').slice(0, 19)}
                    </td>
                    <td className={`py-3 px-4 text-xs whitespace-nowrap ${getActionTextClass(entry.action)}`}>
                      {formatActionLabel(entry.action)}
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-800 whitespace-nowrap">
                      {entry.actor_email}
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-800 max-w-48 truncate">
                      {entry.document_title || '—'}
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-600 max-w-xs truncate">
                      {entry.details || '—'}
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                      {entry.entry_hash.slice(0, 12)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
