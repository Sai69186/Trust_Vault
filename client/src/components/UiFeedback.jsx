import { useEffect, useId, useRef, useState } from 'react';
import { CopyIcon, SearchIcon } from './Icons.jsx';
import { WaveInput } from './WaveInput.jsx';
import '../styles/dominoLoader.css';

export function StatusMessage({ type = 'error', message, onDismiss }) {
  if (!message) {
    return null;
  }

  const isError = type === 'error';
  return (
    <div
      className={`alert ${isError ? 'alert-error' : 'alert-success'}`}
      role={isError ? 'alert' : 'status'}
      aria-live={isError ? 'assertive' : 'polite'}
    >
      <span>{message}</span>
      {onDismiss && (
        <button
          type="button"
          className="alert-dismiss"
          onClick={onDismiss}
          aria-label="Dismiss message"
        >
          ×
        </button>
      )}
    </div>
  );
}

/*
 * From Uiverse.io by satyamchaudharydev - https://uiverse.io/satyamchaudharydev/splendid-husky-54
 * MIT License, Copyright (c) satyamchaudharydev (satyam)
 */
export function LoadingState({ message = 'Loading...' }) {
  return (
    <div className="loading-state" role="status" aria-live="polite">
      <div className="tv-domino-stage" aria-hidden="true">
        <div className="tv-domino-loader">
          <span />
          <span />
          <span />
          <span />
          <span />
          <span />
          <span />
          <span />
        </div>
      </div>
      <span>{message}</span>
    </div>
  );
}

export function EmptyState({ title, description, action = null }) {
  return (
    <div className="empty-state">
      <p className="empty-state-title">{title}</p>
      {description && <p className="muted empty-state-desc">{description}</p>}
      {action && <div className="empty-state-action">{action}</div>}
    </div>
  );
}

export function PermissionBadge({ permission }) {
  if (!permission) {
    return null;
  }
  return <span className={`badge badge-${permission}`}>{permission}</span>;
}

/**
 * Accessible quick-search bar used on document list views.
 */
export function SearchInput({ id, label, value, onChange }) {
  return (
    <div className="search-field">
      <WaveInput
        id={id}
        type="search"
        label={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        leadingIcon={<SearchIcon size={15} />}
        wrapperClassName="tv-wave-field--search"
      />
    </div>
  );
}

/**
 * One-click clipboard copy button for sharing internal document URLs with colleagues.
 */
export function CopyLinkButton({ path, label = 'Copy link', className = 'btn-secondary btn-sm' }) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    const url = `${window.location.origin}${path}`;
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  return (
    <button
      type="button"
      className={className}
      onClick={handleCopy}
      aria-live="polite"
      title={`Copy link to ${path}`}
    >
      <CopyIcon size={14} />
      <span>{copied ? 'Copied!' : label}</span>
    </button>
  );
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  busy = false,
  onConfirm,
  onCancel,
}) {
  const titleId = useId();
  const descId = useId();
  const cancelBtnRef = useRef(null);

  useEffect(() => {
    if (!open) return undefined;
    const previousFocus = document.activeElement;
    cancelBtnRef.current?.focus();

    function onKeyDown(e) {
      if (e.key === 'Escape' && !busy) {
        onCancel();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      if (previousFocus && typeof previousFocus.focus === 'function') {
        previousFocus.focus();
      }
    };
  }, [open, busy, onCancel]);

  if (!open) {
    return null;
  }

  return (
    <div
      className="dialog-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) {
          onCancel();
        }
      }}
    >
      <div
        className="dialog card"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descId}
      >
        <h2 id={titleId}>{title}</h2>
        <p id={descId} className="muted">
          {message}
        </p>
        <div className="actions-bar dialog-actions">
          <button
            ref={cancelBtnRef}
            type="button"
            className="btn-secondary"
            disabled={busy}
            onClick={onCancel}
          >
            {cancelLabel}
          </button>
          <button type="button" className="btn-danger" disabled={busy} onClick={onConfirm}>
            {busy ? 'Working...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
