import React, { useEffect, useRef, useState } from 'react';
import {
  Upload,
  Eye,
  Download,
  Share2,
  Trash2,
  Search,
  FileText,
  AlertTriangle,
} from 'lucide-react';
import {
  deleteDocument,
  fetchDocumentContent,
  getSessionMe,
  listDocuments,
  logoutAccount,
  resolveShareToken,
  uploadDocument,
} from './client/api';
import type { OwnedDocument, SharedDocument, User } from './client/types';
import { AuthScreen } from './client/components/AuthScreen';
import { DocumentViewerModal, type ViewerTarget } from './client/components/DocumentViewerModal';
import { ShareModal } from './client/components/ShareModal';
import { AuditTrailPanel } from './client/components/AuditTrailPanel';
import { AccountPanel } from './client/components/AccountPanel';

type NavTab = 'owned' | 'shared' | 'audit' | 'account';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [adminCount, setAdminCount] = useState(0);
  const [requiresBootstrapSecret, setRequiresBootstrapSecret] = useState(false);
  const [authChecking, setAuthChecking] = useState(true);

  const [activeTab, setActiveTab] = useState<NavTab>('owned');
  const [ownedDocs, setOwnedDocs] = useState<OwnedDocument[]>([]);
  const [sharedDocs, setSharedDocs] = useState<SharedDocument[]>([]);
  const [loadingDocs, setLoadingDocs] = useState(false);
  const [docsError, setDocsError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');

  // Upload state
  const [showUploadBar, setShowUploadBar] = useState(false);
  const [uploadTitle, setUploadTitle] = useState('');
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Modals & Share Link Resolution
  const [viewerTarget, setViewerTarget] = useState<ViewerTarget | null>(null);
  const [shareModalDoc, setShareModalDoc] = useState<OwnedDocument | null>(null);
  const [auditRefreshKey, setAuditRefreshKey] = useState(0);
  const [pendingShareToken, setPendingShareToken] = useState<string | null>(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get('share');
  });
  const [shareBannerError, setShareBannerError] = useState<string | null>(null);

  async function hydrateSession() {
    setAuthChecking(true);
    try {
      const me = await getSessionMe();
      setUser(me.user);
      setAdminCount(me.adminCount);
      setRequiresBootstrapSecret(me.requiresBootstrapSecret);
    } catch {
      setUser(null);
    } finally {
      setAuthChecking(false);
    }
  }

  useEffect(() => {
    hydrateSession();
  }, []);

  async function refreshDocs() {
    if (!user) return;
    setLoadingDocs(true);
    setDocsError(null);
    try {
      const data = await listDocuments();
      setOwnedDocs(data.owned);
      setSharedDocs(data.sharedWithMe);
    } catch (err) {
      setDocsError(err instanceof Error ? err.message : 'Unable to load documents');
    } finally {
      setLoadingDocs(false);
    }
  }

  useEffect(() => {
    if (user) {
      refreshDocs();
    }
  }, [user?.id]);

  // Resolve direct share link (?share=<token>) strictly against server
  useEffect(() => {
    if (!user || !pendingShareToken) return;
    const token = pendingShareToken;
    setPendingShareToken(null);
    setShareBannerError(null);

    // Clear query parameter cleanly without page reload
    const url = new URL(window.location.href);
    url.searchParams.delete('share');
    window.history.replaceState({}, '', url.toString());

    resolveShareToken(token)
      .then(({ document: doc, permission }) => {
        setViewerTarget({
          id: doc.id,
          title: doc.title,
          originalFilename: doc.original_filename,
          mimeType: doc.mime_type,
          permission,
          shareToken: token,
        });
      })
      .catch((err) => {
        setShareBannerError(
          err instanceof Error ? err.message : 'Share link is invalid or has been revoked'
        );
      });
  }, [user, pendingShareToken]);

  async function handleUploadSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!uploadFile) {
      setUploadError('Select a file to upload.');
      return;
    }
    setUploading(true);
    setUploadError(null);
    try {
      await uploadDocument(uploadFile, uploadTitle);
      setUploadFile(null);
      setUploadTitle('');
      if (fileInputRef.current) fileInputRef.current.value = '';
      setShowUploadBar(false);
      await refreshDocs();
      setAuditRefreshKey((k) => k + 1);
      setActiveTab('owned');
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setUploading(false);
    }
  }

  async function handleDownloadDirect(docId: string, fallbackName: string, shareToken?: string) {
    setDocsError(null);
    try {
      const url = shareToken
        ? `/api/share/${encodeURIComponent(shareToken)}/download`
        : `/api/documents/${encodeURIComponent(docId)}/download`;
      const { blob, filename } = await fetchDocumentContent(url);
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = objUrl;
      a.download = filename || fallbackName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(objUrl);
      setAuditRefreshKey((k) => k + 1);
    } catch (err) {
      setDocsError(err instanceof Error ? err.message : 'Download refused by server');
    }
  }

  async function handleDeleteDocument(doc: OwnedDocument) {
    setDocsError(null);
    try {
      await deleteDocument(doc.id);
      await refreshDocs();
      setAuditRefreshKey((k) => k + 1);
    } catch (err) {
      setDocsError(err instanceof Error ? err.message : 'Unable to delete document');
    }
  }

  async function handleLogout() {
    await logoutAccount();
    setUser(null);
    setOwnedDocs([]);
    setSharedDocs([]);
    setViewerTarget(null);
    setShareModalDoc(null);
  }

  if (authChecking) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center text-sm text-slate-600">
        Verifying session...
      </div>
    );
  }

  if (!user) {
    return (
      <AuthScreen
        pendingShareToken={pendingShareToken}
        onAuthenticated={async (authenticatedUser) => {
          setUser(authenticatedUser);
          try {
            const me = await getSessionMe();
            setAdminCount(me.adminCount);
            setRequiresBootstrapSecret(me.requiresBootstrapSecret);
          } catch {
            // Keep authenticated user state
          }
        }}
      />
    );
  }

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const filteredOwned = ownedDocs.filter(
    (d) =>
      d.title.toLowerCase().includes(normalizedQuery) ||
      d.original_filename.toLowerCase().includes(normalizedQuery)
  );
  const filteredShared = sharedDocs.filter(
    (d) =>
      d.title.toLowerCase().includes(normalizedQuery) ||
      d.original_filename.toLowerCase().includes(normalizedQuery) ||
      d.owner_email.toLowerCase().includes(normalizedQuery)
  );

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      {/* Three-zone single-row header */}
      <header className="bg-white border-b border-slate-200 sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <a
            href="#owned"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('owned');
            }}
            className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
          >
            TrustVault
          </a>

          <nav className="flex items-center gap-6 overflow-x-auto text-sm font-medium">
            <button
              type="button"
              onClick={() => setActiveTab('owned')}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'owned'
                  ? 'border-slate-900 text-slate-900'
                  : 'border-transparent text-slate-600 hover:text-slate-900'
              }`}
            >
              My Documents
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('shared')}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'shared'
                  ? 'border-slate-900 text-slate-900'
                  : 'border-transparent text-slate-600 hover:text-slate-900'
              }`}
            >
              Shared With Me
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('audit')}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'audit'
                  ? 'border-slate-900 text-slate-900'
                  : 'border-transparent text-slate-600 hover:text-slate-900'
              }`}
            >
              Audit Trail
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('account')}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'account'
                  ? 'border-slate-900 text-slate-900'
                  : 'border-transparent text-slate-600 hover:text-slate-900'
              }`}
            >
              Account
            </button>
          </nav>

          <button
            type="button"
            onClick={() => {
              setActiveTab('owned');
              setShowUploadBar((v) => !v);
            }}
            className="h-10 px-4 rounded-lg bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 inline-flex items-center gap-2 whitespace-nowrap shrink-0"
          >
            <Upload className="w-4 h-4" />
            <span>Upload Document</span>
          </button>
        </div>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-6 py-8 space-y-6">
        {shareBannerError && (
          <div
            role="alert"
            className="p-4 rounded-lg bg-red-50 border border-red-200 flex items-center justify-between gap-4 text-sm text-red-800"
          >
            <div className="flex items-center gap-2.5">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{shareBannerError}</span>
            </div>
            <button
              type="button"
              onClick={() => setShareBannerError(null)}
              className="text-xs font-medium underline shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {showUploadBar && activeTab === 'owned' && (
          <form
            onSubmit={handleUploadSubmit}
            className="bg-white border border-slate-200 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-center justify-between gap-4">
              <div>
                <h2 className="text-base font-semibold text-slate-900">Upload Confidential Document</h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Stored privately on the server (max 10 MB). Nobody else can reach this file until you share it.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowUploadBar(false)}
                className="text-xs font-medium text-slate-500 hover:text-slate-900"
              >
                Cancel
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
              <div className="md:col-span-5">
                <label htmlFor="doc-title" className="block text-xs font-medium text-slate-700 mb-1">
                  Document Title (optional)
                </label>
                <input
                  id="doc-title"
                  type="text"
                  value={uploadTitle}
                  onChange={(e) => setUploadTitle(e.target.value)}
                  placeholder="Q4 Board Compensation Memo"
                  className="w-full h-10 px-3 rounded-lg border border-slate-300 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900"
                />
              </div>

              <div className="md:col-span-5">
                <label htmlFor="doc-file" className="block text-xs font-medium text-slate-700 mb-1">
                  File
                </label>
                <input
                  id="doc-file"
                  ref={fileInputRef}
                  type="file"
                  required
                  onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
                  className="w-full h-10 px-3 py-1.5 rounded-lg border border-slate-300 text-sm text-slate-700 bg-white file:mr-3 file:py-1 file:px-2.5 file:rounded file:border-0 file:text-xs file:font-medium file:bg-slate-100 file:text-slate-800"
                />
              </div>

              <div className="md:col-span-2">
                <button
                  type="submit"
                  disabled={uploading}
                  className="w-full h-10 px-4 rounded-lg bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
                >
                  {uploading ? 'Uploading...' : 'Save File'}
                </button>
              </div>
            </div>

            {uploadError && (
              <p role="alert" className="text-sm text-red-700">
                {uploadError}
              </p>
            )}
          </form>
        )}

        {activeTab === 'owned' && (
          <section className="space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <h1 className="text-xl font-bold tracking-tight text-slate-900">My Documents</h1>
                <p className="text-sm text-slate-600 mt-0.5 tabular-nums">
                  {ownedDocs.length} {ownedDocs.length === 1 ? 'document' : 'documents'} owned by {user.email}
                </p>
              </div>

              <div className="relative w-full sm:w-72">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter owned documents..."
                  className="w-full h-10 pl-9 pr-3 rounded-lg border border-slate-300 bg-white text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900"
                />
              </div>
            </div>

            {docsError && (
              <div role="alert" className="p-3 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800">
                {docsError}
              </div>
            )}

            {loadingDocs ? (
              <div className="bg-white border border-slate-200 rounded-xl p-10 text-center text-sm text-slate-500">
                Loading your vault...
              </div>
            ) : filteredOwned.length === 0 ? (
              <div className="bg-white border border-slate-200 rounded-xl p-12 text-center space-y-4">
                <FileText className="w-8 h-8 text-slate-400 mx-auto" />
                <div className="space-y-1">
                  <h2 className="text-base font-semibold text-slate-900">
                    {searchQuery ? 'No documents match your filter' : 'No documents uploaded yet'}
                  </h2>
                  <p className="text-sm text-slate-500 max-w-md mx-auto">
                    {searchQuery
                      ? 'Try clearing your search query.'
                      : 'Upload a confidential file to store it privately in your vault before sharing with colleagues.'}
                  </p>
                </div>
                {!searchQuery && (
                  <button
                    type="button"
                    onClick={() => setShowUploadBar(true)}
                    className="h-10 px-4 rounded-lg bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 inline-flex items-center gap-2"
                  >
                    <Upload className="w-4 h-4" />
                    <span>Upload First Document</span>
                  </button>
                )}
              </div>
            ) : (
              <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                        <th className="py-3 px-4">Document</th>
                        <th className="py-3 px-4">SHA-256</th>
                        <th className="py-3 px-4 text-right">Size</th>
                        <th className="py-3 px-4">Sharing</th>
                        <th className="py-3 px-4">Uploaded</th>
                        <th className="py-3 px-4 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 text-sm">
                      {filteredOwned.map((doc) => (
                        <tr key={doc.id} className="hover:bg-slate-50/70">
                          <td className="py-3.5 px-4">
                            <p className="font-medium text-slate-900">{doc.title}</p>
                            <p className="text-xs text-slate-500 font-mono truncate max-w-xs">
                              {doc.original_filename}
                            </p>
                          </td>
                          <td className="py-3.5 px-4 font-mono text-xs text-slate-500 tabular-nums whitespace-nowrap">
                            {doc.sha256_hash.slice(0, 12)}
                          </td>
                          <td className="py-3.5 px-4 text-right font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
                            {formatBytes(doc.size_bytes)}
                          </td>
                          <td className="py-3.5 px-4 text-xs whitespace-nowrap tabular-nums">
                            {doc.share_count && doc.share_count > 0 ? (
                              <span className="text-blue-700 font-medium">
                                Shared with {doc.share_count}
                              </span>
                            ) : (
                              <span className="text-slate-500">Private</span>
                            )}
                          </td>
                          <td className="py-3.5 px-4 text-xs text-slate-500 tabular-nums whitespace-nowrap">
                            {new Date(doc.created_at).toLocaleDateString()}
                          </td>
                          <td className="py-3.5 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() =>
                                  setViewerTarget({
                                    id: doc.id,
                                    title: doc.title,
                                    originalFilename: doc.original_filename,
                                    mimeType: doc.mime_type,
                                    permission: 'owner',
                                  })
                                }
                                className="h-8 px-2.5 rounded-md border border-slate-200 text-xs font-medium text-slate-700 hover:bg-slate-100 inline-flex items-center gap-1"
                              >
                                <Eye className="w-3.5 h-3.5" />
                                <span>View</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => handleDownloadDirect(doc.id, doc.original_filename)}
                                className="h-8 px-2.5 rounded-md border border-slate-200 text-xs font-medium text-slate-700 hover:bg-slate-100 inline-flex items-center gap-1"
                              >
                                <Download className="w-3.5 h-3.5" />
                                <span>Download</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => setShareModalDoc(doc)}
                                className="h-8 px-2.5 rounded-md border border-slate-200 text-xs font-medium text-slate-700 hover:bg-slate-100 inline-flex items-center gap-1"
                              >
                                <Share2 className="w-3.5 h-3.5" />
                                <span>Share</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => handleDeleteDocument(doc)}
                                aria-label={`Delete ${doc.title}`}
                                className="h-8 px-2.5 rounded-md border border-red-200 text-xs font-medium text-red-700 hover:bg-red-50 inline-flex items-center gap-1"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                                <span>Delete</span>
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </section>
        )}

        {activeTab === 'shared' && (
          <section className="space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <h1 className="text-xl font-bold tracking-tight text-slate-900">Shared With Me</h1>
                <p className="text-sm text-slate-600 mt-0.5 tabular-nums">
                  {sharedDocs.length} active {sharedDocs.length === 1 ? 'document' : 'documents'} granted to {user.email}
                </p>
              </div>

              <div className="relative w-full sm:w-72">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter shared documents..."
                  className="w-full h-10 pl-9 pr-3 rounded-lg border border-slate-300 bg-white text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900"
                />
              </div>
            </div>

            {docsError && (
              <div role="alert" className="p-3 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800">
                {docsError}
              </div>
            )}

            {loadingDocs ? (
              <div className="bg-white border border-slate-200 rounded-xl p-10 text-center text-sm text-slate-500">
                Loading shared documents...
              </div>
            ) : filteredShared.length === 0 ? (
              <div className="bg-white border border-slate-200 rounded-xl p-12 text-center space-y-2">
                <FileText className="w-8 h-8 text-slate-400 mx-auto" />
                <h2 className="text-base font-semibold text-slate-900">No shared documents</h2>
                <p className="text-sm text-slate-500 max-w-md mx-auto">
                  Documents shared with your account appear here while access remains active.
                </p>
              </div>
            ) : (
              <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                        <th className="py-3 px-4">Document</th>
                        <th className="py-3 px-4">Owner</th>
                        <th className="py-3 px-4">Permission</th>
                        <th className="py-3 px-4 text-right">Size</th>
                        <th className="py-3 px-4">Shared</th>
                        <th className="py-3 px-4 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 text-sm">
                      {filteredShared.map((doc) => (
                        <tr key={doc.share_id} className="hover:bg-slate-50/70">
                          <td className="py-3.5 px-4">
                            <p className="font-medium text-slate-900">{doc.title}</p>
                            <p className="text-xs text-slate-500 font-mono truncate max-w-xs">
                              {doc.original_filename}
                            </p>
                          </td>
                          <td className="py-3.5 px-4 text-xs text-slate-700">
                            {doc.owner_name}{' '}
                            <span className="text-slate-500">({doc.owner_email})</span>
                          </td>
                          <td className="py-3.5 px-4 text-xs whitespace-nowrap">
                            <span
                              className={
                                doc.permission === 'download'
                                  ? 'text-emerald-700 font-medium'
                                  : 'text-amber-700 font-medium'
                              }
                            >
                              {doc.permission === 'download' ? 'View & Download' : 'View Only'}
                            </span>
                          </td>
                          <td className="py-3.5 px-4 text-right font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
                            {formatBytes(doc.size_bytes)}
                          </td>
                          <td className="py-3.5 px-4 text-xs text-slate-500 tabular-nums whitespace-nowrap">
                            {new Date(doc.shared_at).toLocaleDateString()}
                          </td>
                          <td className="py-3.5 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() =>
                                  setViewerTarget({
                                    id: doc.id,
                                    title: doc.title,
                                    originalFilename: doc.original_filename,
                                    mimeType: doc.mime_type,
                                    permission: doc.permission,
                                  })
                                }
                                className="h-8 px-2.5 rounded-md border border-slate-200 text-xs font-medium text-slate-700 hover:bg-slate-100 inline-flex items-center gap-1"
                              >
                                <Eye className="w-3.5 h-3.5" />
                                <span>View</span>
                              </button>
                              {doc.permission === 'download' && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    handleDownloadDirect(doc.id, doc.original_filename)
                                  }
                                  className="h-8 px-2.5 rounded-md border border-slate-200 text-xs font-medium text-slate-700 hover:bg-slate-100 inline-flex items-center gap-1"
                                >
                                  <Download className="w-3.5 h-3.5" />
                                  <span>Download</span>
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </section>
        )}

        {activeTab === 'audit' && (
          <AuditTrailPanel
            user={user}
            ownedDocs={ownedDocs}
            refreshKey={auditRefreshKey}
          />
        )}

        {activeTab === 'account' && (
          <AccountPanel
            user={user}
            adminCount={adminCount}
            requiresBootstrapSecret={requiresBootstrapSecret}
            onUserUpdated={(updated) => {
              setUser(updated);
              setAuditRefreshKey((k) => k + 1);
            }}
            onLogout={handleLogout}
          />
        )}
      </main>

      {viewerTarget && (
        <DocumentViewerModal
          target={viewerTarget}
          onClose={() => setViewerTarget(null)}
          onRefreshLogs={() => setAuditRefreshKey((k) => k + 1)}
        />
      )}

      {shareModalDoc && (
        <ShareModal
          document={shareModalDoc}
          onClose={() => setShareModalDoc(null)}
          onChanged={() => {
            refreshDocs();
            setAuditRefreshKey((k) => k + 1);
          }}
        />
      )}
    </div>
  );
}
