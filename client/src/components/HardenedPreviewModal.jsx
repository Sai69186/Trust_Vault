import { useContext, useEffect, useRef, useState } from 'react';
import { fetchDocumentBlob } from '../api.js';
import { AuthContext } from '../auth/useAuth.js';
import { LoadingState, StatusMessage } from './UiFeedback.jsx';
import '../styles/hardenedPreview.css';

/**
 * Hardened in-app view-only document preview.
 * - Fetches document bytes with both httpOnly cookies and Bearer JWT so cross-origin auth works.
 * - Renders images onto a watermarked <canvas>, text inside a non-selectable block, and PDFs
 *   with `#toolbar=0` while hiding content under `@media print`.
 * - Note: This deters casual saving/printing in browser UI, though true OS screenshot DRM is impossible.
 */
export function HardenedPreviewModal({ documentItem, onClose }) {
  const auth = useContext(AuthContext);
  const user = auth?.user ?? null;
  const canvasRef = useRef(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [textContent, setTextContent] = useState(null);
  const [blobUrl, setBlobUrl] = useState(null);
  const [mimeType, setMimeType] = useState('');

  const watermarkText = `${user?.username || 'viewer'} • VIEW ONLY • ${new Date().toISOString().slice(0, 16)}`;

  useEffect(() => {
    if (!documentItem?.id) return undefined;

    let active = true;
    let createdObjectUrl = null;

    async function loadPreview() {
      setLoading(true);
      setError('');
      setTextContent(null);
      setBlobUrl(null);

      try {
        const { blob, contentType } = await fetchDocumentBlob(
          `/api/documents/${encodeURIComponent(documentItem.id)}/view`
        );
        if (!active) return;

        const normalizedMime = contentType.split(';')[0].trim().toLowerCase();
        setMimeType(normalizedMime);

        if (normalizedMime === 'text/plain') {
          const text = await blob.text();
          if (active) {
            setTextContent(text);
          }
        } else if (normalizedMime === 'application/pdf' || normalizedMime.startsWith('image/')) {
          createdObjectUrl = URL.createObjectURL(blob);
          setBlobUrl(createdObjectUrl);
        }
      } catch (err) {
        if (active) {
          setError(err.message || 'Unable to preview document.');
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    loadPreview();

    return () => {
      active = false;
      if (createdObjectUrl) {
        URL.revokeObjectURL(createdObjectUrl);
      }
    };
  }, [documentItem?.id]);

  // Draw image previews onto a watermarked canvas to deter casual right-click Save As.
  useEffect(() => {
    if (!blobUrl || !mimeType.startsWith('image/') || !canvasRef.current) {
      return undefined;
    }

    let cancelled = false;
    const img = new Image();
    img.onload = () => {
      if (cancelled || !canvasRef.current) return;
      const canvas = canvasRef.current;
      canvas.width = img.naturalWidth || 800;
      canvas.height = img.naturalHeight || 600;
      const ctx = canvas.getContext('2d');
      if (!ctx) return;

      ctx.drawImage(img, 0, 0);
      ctx.save();
      ctx.font = `bold ${Math.max(16, Math.floor(canvas.width / 32))}px sans-serif`;
      ctx.fillStyle = 'rgba(15, 23, 42, 0.24)';
      ctx.rotate(-Math.PI / 8);
      for (let y = -canvas.height; y < canvas.height * 2; y += 160) {
        for (let x = -canvas.width; x < canvas.width * 2; x += 340) {
          ctx.fillText(watermarkText, x, y);
        }
      }
      ctx.restore();
    };
    img.src = blobUrl;

    return () => {
      cancelled = true;
    };
  }, [blobUrl, mimeType, watermarkText]);

  if (!documentItem) {
    return null;
  }

  return (
    <div
      className="tv-preview-overlay"
      role="dialog"
      aria-modal="true"
      aria-labelledby="tv-preview-title"
      onContextMenu={(e) => e.preventDefault()}
    >
      <div className="tv-preview-modal">
        <div className="tv-preview-header">
          <div>
            <h2 id="tv-preview-title" className="tv-preview-title">
              {documentItem.title}
            </h2>
            <div className="tv-preview-sub">
              Hardened view-only preview (downloads/printing restricted where supported)
            </div>
          </div>
          <button type="button" className="btn-secondary btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        <div className="tv-preview-body">
          <div className="tv-preview-watermark" aria-hidden="true">
            {watermarkText}
          </div>

          {loading ? (
            <LoadingState message="Loading secure preview..." />
          ) : error ? (
            <StatusMessage type="error" message={error} />
          ) : textContent !== null ? (
            <pre className="tv-preview-text">{textContent}</pre>
          ) : mimeType.startsWith('image/') ? (
            <canvas ref={canvasRef} className="tv-preview-canvas" />
          ) : mimeType === 'application/pdf' && blobUrl ? (
            <iframe
              title={documentItem.title}
              src={`${blobUrl}#toolbar=0&navpanes=0`}
              className="tv-preview-frame"
            />
          ) : (
            <div className="tv-preview-notice">
              Inline browser preview is unavailable for this format ({mimeType || 'document'}). Use{' '}
              <strong>Download</strong> if your permission level allows it.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
