/**
 * Formats a byte count into human-readable units (B, KB, MB, GB).
 */
export function formatFileSize(bytes) {
  const num = Number(bytes);
  if (!Number.isFinite(num) || num < 0) {
    return '—';
  }
  if (num < 1024) {
    return `${num} B`;
  }
  if (num < 1024 * 1024) {
    return `${(num / 1024).toFixed(1)} KB`;
  }
  if (num < 1024 * 1024 * 1024) {
    return `${(num / (1024 * 1024)).toFixed(2)} MB`;
  }
  return `${(num / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

/**
 * Formats an ISO UTC timestamp string in the user's local timezone.
 */
export function formatLocalDateTime(isoString) {
  if (!isoString) {
    return '—';
  }
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) {
    return '—';
  }
  return date.toLocaleString(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  });
}

/**
 * Derives a compact display badge and tone from a MIME type or document title/filename.
 */
export function getFileBadgeInfo(mimeType, title = '') {
  const mime = String(mimeType || '').toLowerCase();
  const lowerTitle = String(title || '').toLowerCase();

  if (mime === 'application/pdf' || lowerTitle.endsWith('.pdf')) {
    return { label: 'PDF', tone: 'pdf' };
  }
  if (mime.startsWith('image/') || /\.(png|jpe?g)$/.test(lowerTitle)) {
    return {
      label: mime === 'image/png' || lowerTitle.endsWith('.png') ? 'PNG' : 'JPG',
      tone: 'img',
    };
  }
  if (
    mime === 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' ||
    lowerTitle.endsWith('.docx')
  ) {
    return { label: 'DOCX', tone: 'doc' };
  }
  if (mime === 'text/plain' || lowerTitle.endsWith('.txt')) {
    return { label: 'TXT', tone: 'txt' };
  }
  return { label: 'FILE', tone: 'default' };
}

/**
 * Converts a structured audit_log.details JSON object into readable label/value pairs.
 */
export function formatAuditDetails(details) {
  if (!details || typeof details !== 'object') {
    return [];
  }

  return Object.entries(details)
    .filter(([, val]) => val !== null && val !== undefined && val !== '')
    .map(([key, val]) => ({
      key: key.replace(/_/g, ' '),
      value: typeof val === 'object' ? JSON.stringify(val) : String(val),
    }));
}
