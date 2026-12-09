import React, { useEffect, useState } from 'react';
import { Copy, Check, UserPlus, ShieldOff, X } from 'lucide-react';
import {
  createDocumentShare,
  listDocumentShares,
  revokeDocumentShare,
} from '../api';
import type { OwnedDocument, ShareItem, SharePermission } from '../types';

interface ShareModalProps {
  document: OwnedDocument;
  onClose: () => void;
  onChanged: () => void;
}

export function ShareModal({ document: doc, onClose, onChanged }: ShareModalProps) {
  const [shares, setShares] = useState<ShareItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [email, setEmail] = useState('');
  const [permission, setPermission] = useState<SharePermission>('view');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  async function loadShares() {
    setLoading(true);
    setError(null);
    try {
      const res = await listDocumentShares(doc.id);
      setShares(res.shares);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load sharing rules');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadShares();
  }, [doc.id]);

  async function handleGrant(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await createDocumentShare(doc.id, email.trim(), permission);
      setEmail('');
      await loadShares();
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to share document');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleRevoke(shareId: string) {
    setError(null);
    try {
      await revokeDocumentShare(doc.id, shareId);
      await loadShares();
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to revoke share');
    }
  }

  async function handleCopyLink(share: ShareItem) {
    const shareUrl = `${window.location.origin}/?share=${share.share_token}`;
    await navigator.clipboard.writeText(shareUrl);
    setCopiedId(share.id);
    setTimeout(() => setCopiedId((prev) => (prev === share.id ? null : prev)), 2000);
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/50 backdrop-blur-xs flex items-center justify-center p-4 sm:p-6"
      role="dialog"
      aria-modal="true"
      aria-label={`Manage access for ${doc.title}`}
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-2xl max-h-[88vh] flex flex-col overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-slate-900 truncate">
              Manage Access · {doc.title}
            </h2>
            <p className="text-xs text-slate-500 mt-0.5 truncate">
              Grant view or download access by registered email, or revoke immediately.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close share dialog"
            className="h-9 w-9 rounded-lg border border-slate-200 text-slate-600 hover:text-slate-900 hover:bg-slate-50 inline-flex items-center justify-center shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 overflow-auto space-y-6">
          <form onSubmit={handleGrant} className="grid grid-cols-1 sm:grid-cols-12 gap-3 items-end">
            <div className="sm:col-span-6">
              <label htmlFor="share-email" className="block text-xs font-medium text-slate-700 mb-1">
                Recipient Email
              </label>
              <input
                id="share-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="colleague@company.com"
                className="w-full h-10 px-3 rounded-lg border border-slate-300 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900"
              />
            </div>

            <div className="sm:col-span-3">
              <label htmlFor="share-perm" className="block text-xs font-medium text-slate-700 mb-1">
                Permission
              </label>
              <select
                id="share-perm"
                value={permission}
                onChange={(e) => setPermission(e.target.value as SharePermission)}
                className="w-full h-10 px-3 rounded-lg border border-slate-300 bg-white text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900"
              >
                <option value="view">View only</option>
                <option value="download">View &amp; Download</option>
              </select>
            </div>

            <div className="sm:col-span-3">
              <button
                type="submit"
                disabled={submitting}
                className="w-full h-10 px-4 rounded-lg bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 disabled:opacity-60 inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
              >
                <UserPlus className="w-4 h-4" />
                <span>{submitting ? 'Granting...' : 'Grant Access'}</span>
              </button>
            </div>
          </form>

          {error && (
            <div
              role="alert"
              className="p-3 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800"
            >
              {error}
            </div>
          )}

          <div className="border-t border-slate-200 pt-5 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">Access History &amp; Active Grants</h3>

            {loading ? (
              <p className="text-sm text-slate-500 py-4">Loading share records...</p>
            ) : shares.length === 0 ? (
              <p className="text-sm text-slate-500 py-4">
                This document is private. No colleagues have been granted access yet.
              </p>
            ) : (
              <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg">
                {shares.map((share) => {
                  const isRevoked = Boolean(share.revoked_at);
                  return (
                    <div
                      key={share.id}
                      className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-white"
                    >
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-slate-900 truncate">
                          {share.recipient_name}{' '}
                          <span className="text-slate-500 font-normal">({share.recipient_email})</span>
                        </p>
                        <p className="text-xs text-slate-500 flex flex-wrap items-center gap-2 mt-0.5 tabular-nums">
                          <span className={share.permission === 'download' ? 'text-emerald-700 font-medium' : 'text-amber-700 font-medium'}>
                            {share.permission === 'download' ? 'View & Download' : 'View Only'}
                          </span>
                          <span aria-hidden="true">·</span>
                          {isRevoked ? (
                            <span className="text-red-700 font-medium">
                              Revoked {new Date(share.revoked_at!).toLocaleString()}
                            </span>
                          ) : (
                            <span className="text-slate-600">
                              Active since {new Date(share.created_at).toLocaleString()}
                            </span>
                          )}
                        </p>
                      </div>

                      {!isRevoked && (
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            type="button"
                            onClick={() => handleCopyLink(share)}
                            className="h-9 px-3 rounded-lg border border-slate-200 text-xs font-medium text-slate-700 hover:bg-slate-50 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                          >
                            {copiedId === share.id ? (
                              <>
                                <Check className="w-3.5 h-3.5 text-emerald-700" />
                                <span>Copied</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3.5 h-3.5" />
                                <span>Copy Link</span>
                              </>
                            )}
                          </button>
                          <button
                            type="button"
                            onClick={() => handleRevoke(share.id)}
                            className="h-9 px-3 rounded-lg border border-red-200 text-xs font-medium text-red-700 hover:bg-red-50 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                          >
                            <ShieldOff className="w-3.5 h-3.5" />
                            <span>Revoke</span>
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
