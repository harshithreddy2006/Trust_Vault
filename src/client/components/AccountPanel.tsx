import React, { useState } from 'react';
import { LogOut, Shield } from 'lucide-react';
import { claimAdminRole } from '../api';
import type { User } from '../types';

interface AccountPanelProps {
  user: User;
  adminCount: number;
  requiresBootstrapSecret: boolean;
  onUserUpdated: (user: User) => void;
  onLogout: () => void;
}

export function AccountPanel({
  user,
  adminCount,
  requiresBootstrapSecret,
  onUserUpdated,
  onLogout,
}: AccountPanelProps) {
  const [secret, setSecret] = useState('');
  const [claiming, setClaiming] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  async function handleClaimAdmin(e: React.FormEvent) {
    e.preventDefault();
    setClaiming(true);
    setError(null);
    setSuccess(null);
    try {
      const res = await claimAdminRole(secret);
      onUserUpdated(res.user);
      setSecret('');
      setSuccess('Administrator role granted. Full workspace audit logs are now visible.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to claim admin role');
    } finally {
      setClaiming(false);
    }
  }

  return (
    <div className="max-w-2xl space-y-8">
      <div>
        <h1 className="text-xl font-bold tracking-tight text-slate-900">Account &amp; Role</h1>
        <p className="text-sm text-slate-600 mt-1">
          Session credentials and authorization role enforced on the server.
        </p>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
        <div className="p-6 flex items-center justify-between gap-4">
          <div>
            <p className="text-base font-semibold text-slate-900">{user.name}</p>
            <p className="text-sm text-slate-600 mt-0.5 flex items-center gap-2 tabular-nums">
              <span>{user.email}</span>
              <span aria-hidden="true">·</span>
              <span className={user.role === 'admin' ? 'text-blue-700 font-medium' : 'text-slate-700'}>
                {user.role === 'admin' ? 'Administrator' : 'Standard User'}
              </span>
            </p>
          </div>
          <button
            type="button"
            onClick={onLogout}
            className="h-10 px-4 rounded-lg border border-slate-300 bg-white text-sm font-medium text-slate-700 hover:bg-slate-50 inline-flex items-center gap-2 whitespace-nowrap shrink-0"
          >
            <LogOut className="w-4 h-4" />
            <span>Sign Out</span>
          </button>
        </div>

        <div className="p-6 text-xs text-slate-500 flex flex-wrap gap-4 tabular-nums">
          <span>Account ID: <code className="text-slate-700">{user.id}</code></span>
          <span aria-hidden="true">·</span>
          <span>Created: {new Date(user.created_at).toLocaleString()}</span>
        </div>
      </div>

      {user.role !== 'admin' && (
        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
          <div className="flex items-start gap-3">
            <Shield className="w-5 h-5 text-slate-700 shrink-0 mt-0.5" />
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Administrator Access</h2>
              <p className="text-sm text-slate-600 mt-1">
                {requiresBootstrapSecret
                  ? 'Enter the server ADMIN_BOOTSTRAP_SECRET to elevate this account to Administrator.'
                  : adminCount === 0
                  ? 'No workspace administrator has been claimed yet. You can claim the initial administrator role once.'
                  : 'An administrator already exists for this workspace. Additional admins require ADMIN_BOOTSTRAP_SECRET on the server.'}
              </p>
            </div>
          </div>

          {(requiresBootstrapSecret || adminCount === 0) && (
            <form onSubmit={handleClaimAdmin} className="flex flex-col sm:flex-row gap-3">
              {requiresBootstrapSecret && (
                <input
                  type="password"
                  required
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder="Server admin bootstrap secret"
                  className="flex-1 h-10 px-3 rounded-lg border border-slate-300 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900"
                />
              )}
              <button
                type="submit"
                disabled={claiming}
                className="h-10 px-4 rounded-lg bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                {claiming ? 'Verifying...' : 'Claim Admin Role'}
              </button>
            </form>
          )}

          {error && (
            <p role="alert" className="text-sm text-red-700">
              {error}
            </p>
          )}
          {success && (
            <p className="text-sm text-emerald-700 font-medium">{success}</p>
          )}
        </div>
      )}
    </div>
  );
}
