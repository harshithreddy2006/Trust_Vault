import React, { useEffect, useState } from 'react';
import { Download, X, Eye, AlertTriangle } from 'lucide-react';
import { fetchDocumentContent } from '../api';
import type { SharePermission } from '../types';

export interface ViewerTarget {
  id: string;
  title: string;
  originalFilename: string;
  mimeType: string;
  permission: 'owner' | SharePermission;
  shareToken?: string;
}

interface DocumentViewerModalProps {
  target: ViewerTarget;
  onClose: () => void;
  onRefreshLogs?: () => void;
}

export function DocumentViewerModal({
  target,
  onClose,
  onRefreshLogs,
}: DocumentViewerModalProps) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [textPreview, setTextPreview] = useState<string | null>(null);
  const [objectUrl, setObjectUrl] = useState<string | null>(null);
  const [resolvedMime, setResolvedMime] = useState<string>(target.mimeType);
  const [downloading, setDownloading] = useState(false);

  const canDownload = target.permission === 'owner' || target.permission === 'download';

  useEffect(() => {
    let cancelled = false;
    let createdUrl: string | null = null;

    async function load() {
      setLoading(true);
      setError(null);
      setTextPreview(null);
      setObjectUrl(null);

      try {
        const viewUrl = target.shareToken
          ? `/api/share/${encodeURIComponent(target.shareToken)}/view`
          : `/api/documents/${encodeURIComponent(target.id)}/view`;

        const { blob, contentType } = await fetchDocumentContent(viewUrl);
        if (cancelled) return;

        const mime = contentType || target.mimeType || 'application/octet-stream';
        setResolvedMime(mime);

        const isTextLike =
          mime.startsWith('text/') ||
          mime.includes('json') ||
          mime.includes('xml') ||
          mime.includes('csv') ||
          mime.includes('javascript') ||
          /\.(txt|md|json|csv|log|ts|tsx|js|py|yml|yaml|sql|xml)$/i.test(target.originalFilename);

        if (isTextLike && blob.size <= 512 * 1024) {
          const text = await blob.text();
          if (!cancelled) {
            setTextPreview(text);
          }
        } else {
          createdUrl = URL.createObjectURL(blob);
          setObjectUrl(createdUrl);
        }

        onRefreshLogs?.();
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Unable to load document');
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    load();

    return () => {
      cancelled = true;
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
      }
    };
  }, [target.id, target.shareToken, target.mimeType, target.originalFilename]);

  async function handleDownload() {
    setDownloading(true);
    setError(null);
    try {
      const downloadUrl = target.shareToken
        ? `/api/share/${encodeURIComponent(target.shareToken)}/download`
        : `/api/documents/${encodeURIComponent(target.id)}/download`;
      const { blob, filename } = await fetchDocumentContent(downloadUrl);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = filename || target.originalFilename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      onRefreshLogs?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download refused');
    } finally {
      setDownloading(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/50 backdrop-blur-xs flex items-center justify-center p-4 sm:p-6"
      role="dialog"
      aria-modal="true"
      aria-label={`Preview ${target.title}`}
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-4xl max-h-[88vh] flex flex-col overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-slate-900 truncate">{target.title}</h2>
            <p className="text-xs text-slate-500 flex items-center gap-2 mt-0.5">
              <span className="truncate">{target.originalFilename}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">{resolvedMime}</span>
              <span aria-hidden="true">·</span>
              <span>
                {target.permission === 'owner'
                  ? 'Owner Access'
                  : target.permission === 'download'
                  ? 'View & Download'
                  : 'View Only'}
              </span>
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {canDownload ? (
              <button
                type="button"
                onClick={handleDownload}
                disabled={downloading || Boolean(error)}
                className="h-9 px-3.5 rounded-lg bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50 inline-flex items-center gap-2 whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{downloading ? 'Downloading...' : 'Download'}</span>
              </button>
            ) : (
              <span className="text-xs text-amber-700 font-medium inline-flex items-center gap-1.5 px-2.5 py-1.5">
                <Eye className="w-3.5 h-3.5" />
                <span>View only (download blocked)</span>
              </span>
            )}
            <button
              type="button"
              onClick={onClose}
              aria-label="Close preview"
              className="h-9 w-9 rounded-lg border border-slate-200 text-slate-600 hover:text-slate-900 hover:bg-slate-50 inline-flex items-center justify-center"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-auto bg-slate-50 p-6">
          {loading ? (
            <div className="h-64 flex items-center justify-center text-sm text-slate-500">
              Verifying server authorization and loading document...
            </div>
          ) : error ? (
            <div className="max-w-lg mx-auto my-12 p-6 bg-white border border-red-200 rounded-lg space-y-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-red-800">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>Server Refused Access</span>
              </div>
              <p className="text-sm text-red-700">{error}</p>
            </div>
          ) : textPreview !== null ? (
            <pre className="p-5 bg-white border border-slate-200 rounded-lg text-xs leading-relaxed text-slate-800 font-mono whitespace-pre-wrap break-words">
              {textPreview}
            </pre>
          ) : objectUrl && resolvedMime.startsWith('image/') ? (
            <div className="flex items-center justify-center bg-white border border-slate-200 rounded-lg p-4">
              <img
                src={objectUrl}
                alt={target.title}
                referrerPolicy="no-referrer"
                className="max-h-[65vh] max-w-full object-contain"
              />
            </div>
          ) : objectUrl && resolvedMime === 'application/pdf' ? (
            <iframe
              src={objectUrl}
              title={target.title}
              sandbox="allow-same-origin"
              className="w-full h-[65vh] bg-white border border-slate-200 rounded-lg"
            />
          ) : (
            <div className="max-w-md mx-auto my-12 p-6 bg-white border border-slate-200 rounded-lg text-center space-y-3">
              <p className="text-sm font-medium text-slate-900">
                Inline preview is not available for this binary format.
              </p>
              <p className="text-xs text-slate-500">
                {canDownload
                  ? 'Use the Download button above to save the original file.'
                  : 'Your current permission is View Only, so binary download is disabled by the server.'}
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
