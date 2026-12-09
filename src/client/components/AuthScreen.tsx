import React, { useState } from 'react';
import { ShieldCheck, Lock, FileCheck2 } from 'lucide-react';
import { loginAccount, registerAccount } from '../api';
import type { User } from '../types';

interface AuthScreenProps {
  onAuthenticated: (user: User) => void;
  pendingShareToken: string | null;
}

export function AuthScreen({ onAuthenticated, pendingShareToken }: AuthScreenProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === 'register') {
        const res = await registerAccount({ name, email, password });
        onAuthenticated(res.user);
      } else {
        const res = await loginAccount({ email, password });
        onAuthenticated(res.user);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      <header className="border-b border-slate-200 bg-white">
        <div className="max-w-6xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <span className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0">
            TrustVault
          </span>
          <span className="text-sm text-slate-500 whitespace-nowrap shrink-0">
            Server-Enforced Document Vault
          </span>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-12 lg:py-20 grid grid-cols-1 lg:grid-cols-12 gap-12 items-start">
        <section className="lg:col-span-7 space-y-8 pt-2">
          <div className="space-y-4">
            <p className="text-xs font-medium text-blue-700 tracking-wide">
              Confidential File Exchange
            </p>
            <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 text-balance max-w-xl">
              Share sensitive documents with verifiable revocation and an immutable trail.
            </h1>
            <p className="text-base text-slate-600 leading-relaxed max-w-xl">
              Every uploaded file remains private to its owner by default. Access checks, permission
              boundaries, and session verification run strictly on the server on every request.
            </p>
          </div>

          <div className="border-t border-slate-200 pt-8 grid grid-cols-1 sm:grid-cols-3 gap-6 bg-[#f5eaea]">
            <div className="space-y-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Lock className="w-4 h-4 text-slate-700 shrink-0" />
                <span>Private by Default</span>
              </div>
              <p className="text-sm text-slate-600 leading-relaxed">
                Unshared document IDs and links are refused on the server with zero client bypass.
              </p>
            </div>

            <div className="space-y-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <ShieldCheck className="w-4 h-4 text-slate-700 shrink-0" />
                <span>Instant Revocation</span>
              </div>
              <p className="text-sm text-slate-600 leading-relaxed">
                Revoking a colleague immediately invalidates document IDs and direct share tokens.
              </p>
            </div>

            <div className="space-y-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <FileCheck2 className="w-4 h-4 text-slate-700 shrink-0" />
                <span>Hash-Chained Log</span>
              </div>
              <p className="text-sm text-slate-600 leading-relaxed">
                Every view, download, share, and denial appends a cryptographically linked record.
              </p>
            </div>
          </div>
        </section>

        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-8">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg mb-6">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError(null);
              }}
              className={`flex-1 py-2 px-3 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                mode === 'login'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError(null);
              }}
              className={`flex-1 py-2 px-3 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                mode === 'register'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Create Account
            </button>
          </div>

          {pendingShareToken && (
            <div className="mb-5 p-3 rounded-lg bg-slate-50 border border-slate-200 text-xs text-slate-700">
              Sign in with the invited account to verify access to this shared link.
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <div>
                <label htmlFor="auth-name" className="block text-sm font-medium text-slate-700 mb-1.5">
                  Full Name
                </label>
                <input
                  id="auth-name"
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Alex Rivera"
                  className="w-full h-10 px-3 rounded-lg border border-slate-300 bg-white text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900 focus:border-slate-900"
                />
              </div>
            )}

            <div>
              <label htmlFor="auth-email" className="block text-sm font-medium text-slate-700 mb-1.5">
                Work Email
              </label>
              <input
                id="auth-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="alex@company.com"
                className="w-full h-10 px-3 rounded-lg border border-slate-300 bg-white text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900 focus:border-slate-900"
              />
            </div>

            <div>
              <label htmlFor="auth-password" className="block text-sm font-medium text-slate-700 mb-1.5">
                Password
              </label>
              <input
                id="auth-password"
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={mode === 'register' ? 'Minimum 8 characters' : 'Enter password'}
                className="w-full h-10 px-3 rounded-lg border border-slate-300 bg-white text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900 focus:border-slate-900"
              />
            </div>

            {error && (
              <div
                role="alert"
                className="p-3 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800"
              >
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full h-10 px-4 rounded-lg bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0"
            >
              {submitting
                ? mode === 'register'
                  ? 'Creating Account...'
                  : 'Signing In...'
                : mode === 'register'
                ? 'Create Account'
                : 'Sign In'}
            </button>
          </form>
        </section>
      </main>
    </div>
  );
}
