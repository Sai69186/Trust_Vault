import { useCallback, useContext, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { apiFetch, apiUrl } from '../api.js';
import { AuthContext } from '../auth/useAuth.js';
import { AuditCheckIcon, DownloadIcon, EyeIcon } from '../components/Icons.jsx';
import {
  ConfirmDialog,
  CopyLinkButton,
  EmptyState,
  LoadingState,
  PermissionBadge,
  StatusMessage,
} from '../components/UiFeedback.jsx';
import { WaveInput } from '../components/WaveInput.jsx';
import { formatFileSize, formatLocalDateTime, getFileBadgeInfo } from '../utils/format.js';

export function DocumentDetails() {
  const { id } = useParams();
  const navigate = useNavigate();
  const auth = useContext(AuthContext);
  const callerIsAdmin = auth?.user?.role === 'admin';

  const [doc, setDoc] = useState(null);
  const [loading, setLoading] = useState(true);
  const [pageStatus, setPageStatus] = useState(null); // 404 | 403 | null
  const [error, setError] = useState('');

  const [shareTarget, setShareTarget] = useState('');
  const [sharePermission, setSharePermission] = useState('view');
  const [actionBusy, setActionBusy] = useState(false);
  const [actionError, setActionError] = useState('');
  const [actionSuccess, setActionSuccess] = useState('');

  // Confirm dialog state: { type: 'revoke', share } | { type: 'delete' } | null
  const [pendingConfirm, setPendingConfirm] = useState(null);

  const loadDetails = useCallback(async () => {
    setPageStatus(null);
    setError('');
    try {
      const data = await apiFetch(`/api/documents/${encodeURIComponent(id)}`);
      setDoc(data);
    } catch (err) {
      if (err.status === 401) {
        navigate('/login', { replace: true });
        return;
      }
      if (err.status === 404) {
        setPageStatus(404);
      } else if (err.status === 403) {
        setPageStatus(403);
      } else {
        setError(err.message);
      }
    } finally {
      setLoading(false);
    }
  }, [id, navigate]);

  useEffect(() => {
    setLoading(true);
    loadDetails();
  }, [loadDetails]);

  async function handleShare(e) {
    e.preventDefault();
    setActionError('');
    setActionSuccess('');

    if (!shareTarget.trim()) {
      setActionError('Please enter a username or email.');
      return;
    }

    setActionBusy(true);
    try {
      const shared = await apiFetch(`/api/documents/${encodeURIComponent(id)}/shares`, {
        method: 'POST',
        body: {
          usernameOrEmail: shareTarget.trim(),
          permission: sharePermission,
        },
      });
      setShareTarget('');
      setActionSuccess(`Shared with ${shared.username} (${shared.permission}).`);
      await loadDetails();
    } catch (err) {
      if (err.status === 401) {
        navigate('/login', { replace: true });
        return;
      }
      if (err.status === 403) {
        setActionError("You don't have permission");
      } else {
        setActionError(err.message);
      }
    } finally {
      setActionBusy(false);
    }
  }

  async function executeRevoke(share) {
    setActionError('');
    setActionSuccess('');
    setActionBusy(true);
    try {
      await apiFetch(
        `/api/documents/${encodeURIComponent(id)}/shares/${encodeURIComponent(share.id)}`,
        { method: 'DELETE' }
      );
      setPendingConfirm(null);
      setActionSuccess(`Revoked access for ${share.username}.`);
      await loadDetails();
    } catch (err) {
      setPendingConfirm(null);
      if (err.status === 401) {
        navigate('/login', { replace: true });
        return;
      }
      if (err.status === 403) {
        setActionError("You don't have permission");
      } else {
        setActionError(err.message);
      }
    } finally {
      setActionBusy(false);
    }
  }

  async function executeDeleteDocument() {
    setActionError('');
    setActionSuccess('');
    setActionBusy(true);
    try {
      await apiFetch(`/api/documents/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      });
      setPendingConfirm(null);
      navigate('/documents');
    } catch (err) {
      setPendingConfirm(null);
      if (err.status === 401) {
        navigate('/login', { replace: true });
        return;
      }
      if (err.status === 403) {
        setActionError("You don't have permission");
      } else {
        setActionError(err.message);
      }
    } finally {
      setActionBusy(false);
    }
  }

  if (loading) {
    return (
      <section className="card">
        <LoadingState message="Loading document..." />
      </section>
    );
  }

  if (pageStatus === 404) {
    return (
      <section className="card">
        <h1>Document not found</h1>
        <p className="muted">This document does not exist or you do not have access to it.</p>
        <div className="actions-bar">
          <Link
            to={callerIsAdmin ? '/admin/documents' : '/documents'}
            className="btn btn-secondary"
          >
            {callerIsAdmin ? 'Back to All documents' : 'Back to My documents'}
          </Link>
        </div>
      </section>
    );
  }

  if (pageStatus === 403) {
    return (
      <section className="card">
        <h1>You don&apos;t have permission</h1>
        <p className="muted">You are not authorized to access this resource.</p>
        <div className="actions-bar">
          <Link
            to={callerIsAdmin ? '/admin/documents' : '/documents'}
            className="btn btn-secondary"
          >
            {callerIsAdmin ? 'Back to All documents' : 'Back to My documents'}
          </Link>
        </div>
      </section>
    );
  }

  if (error || !doc) {
    return (
      <section className="card">
        <StatusMessage type="error" message={error || 'Unable to load document.'} />
        <Link to={callerIsAdmin ? '/admin/documents' : '/documents'} className="btn btn-secondary">
          {callerIsAdmin ? 'Back to All documents' : 'Back to My documents'}
        </Link>
      </section>
    );
  }

  const isOwner = doc.my_permission === 'owner';
  const isAdmin = doc.my_permission === 'admin';
  const canViewContent =
    isOwner || doc.my_permission === 'view' || doc.my_permission === 'download';
  const canDownload = doc.my_permission === 'download' || isOwner;
  const canManageShares = isOwner || isAdmin;
  const typeBadge = getFileBadgeInfo(doc.mime_type, doc.title);

  return (
    <>
      <div className="breadcrumb-row">
        <Link
          to={isOwner ? '/documents' : isAdmin ? '/admin/documents' : '/shared'}
          className="muted"
        >
          &larr;{' '}
          {isOwner
            ? 'Back to My documents'
            : isAdmin
              ? 'Back to All documents'
              : 'Back to Shared with me'}
        </Link>
      </div>

      <header className="workbench-header">
        <div>
          <div className="doc-title-cell">
            <span className={`file-type-chip file-type-chip--${typeBadge.tone}`}>
              {typeBadge.label}
            </span>
            <h1 className="workbench-header-title">{doc.title}</h1>
          </div>
        </div>
        <div className="workbench-header-right">
          <div className="wb-metric-strip">
            <span className="wb-metric-pill">
              Size <strong>{formatFileSize(doc.size_bytes)}</strong>
            </span>
            <span className="wb-metric-pill">
              Owner <strong>{doc.owner_username}</strong>
            </span>
          </div>
          <PermissionBadge permission={doc.my_permission} />
        </div>
      </header>

      <div className="workbench-split">
        <section className="card">
          <div className="header-row">
            <h2>Access &amp; Controls</h2>
            <PermissionBadge permission={doc.my_permission} />
          </div>

          <StatusMessage type="error" message={actionError} onDismiss={() => setActionError('')} />
          <StatusMessage
            type="success"
            message={actionSuccess}
            onDismiss={() => setActionSuccess('')}
          />

          <div className="metadata-grid">
            <div>
              <div className="metadata-label">Owner</div>
              <div className="metadata-value">{doc.owner_username}</div>
            </div>
            <div>
              <div className="metadata-label">MIME Type</div>
              <div className="metadata-value mono">{doc.mime_type}</div>
            </div>
            <div>
              <div className="metadata-label">Size</div>
              <div className="metadata-value tabular">{formatFileSize(doc.size_bytes)}</div>
            </div>
            <div>
              <div className="metadata-label">Uploaded (Local)</div>
              <div className="metadata-value tabular">{formatLocalDateTime(doc.created_at)}</div>
            </div>
          </div>

          {/* Never render uploaded file bytes inside our React DOM (no iframe, no dangerouslySetInnerHTML).
              Links open directly against our same-origin API so the httpOnly cookie is sent and
              the server enforces authorize() + strict sandbox CSP + Cache-Control: no-store. */}
          <div className="actions-bar">
            {canViewContent && (
              <a
                href={apiUrl(`/api/documents/${encodeURIComponent(doc.id)}/view`)}
                target="_blank"
                rel="noopener noreferrer"
                className="btn"
              >
                <EyeIcon size={15} />
                <span>View</span>
              </a>
            )}

            {canDownload && (
              <a
                href={apiUrl(`/api/documents/${encodeURIComponent(doc.id)}/download`)}
                className="btn btn-secondary"
              >
                <DownloadIcon size={15} />
                <span>Download</span>
              </a>
            )}

            <CopyLinkButton path={`/documents/${doc.id}`} className="btn-secondary" />

            {/* Hidden for UX only - the API refuses unauthorized callers (see loadDocument). */}
            {(isOwner || isAdmin) && (
              <Link
                to={`/documents/${encodeURIComponent(doc.id)}/audit`}
                className="btn btn-secondary"
              >
                <AuditCheckIcon size={15} />
                <span>View Audit Log</span>
              </Link>
            )}
            {isOwner && (
              <button
                type="button"
                className="btn-danger"
                disabled={actionBusy}
                onClick={() => setPendingConfirm({ type: 'delete' })}
              >
                Delete document
              </button>
            )}
          </div>
        </section>

        {/* Owners can grant & revoke shares; admins can view active shares and revoke any user's share. */}
        {canManageShares && (
          <section className="card">
            <h2>{isOwner ? 'Share Document' : 'Document Sharing Oversight'}</h2>

            {isOwner && (
              <form onSubmit={handleShare} className="row share-form-row details-table" noValidate>
                <div className="form-group">
                  <WaveInput
                    id="share-user"
                    label="Username or Email"
                    value={shareTarget}
                    onChange={(e) => setShareTarget(e.target.value)}
                    maxLength={254}
                    aria-invalid={Boolean(actionError && !shareTarget.trim())}
                    required
                  />
                </div>

                <div className="form-group">
                  <label htmlFor="share-permission">Permission</label>
                  <select
                    id="share-permission"
                    value={sharePermission}
                    onChange={(e) => setSharePermission(e.target.value)}
                  >
                    <option value="view">view (preview only)</option>
                    <option value="download">download (preview &amp; save)</option>
                  </select>
                </div>

                <button type="submit" disabled={actionBusy}>
                  Share
                </button>
              </form>
            )}

            <div className="details-table">
              <h3>Active Shares ({Array.isArray(doc.shares) ? doc.shares.length : 0})</h3>
              {!Array.isArray(doc.shares) || doc.shares.length === 0 ? (
                <EmptyState
                  title="Not shared with anyone yet"
                  description="Use the form above to grant access."
                />
              ) : (
                <div className="table-wrap">
                  <table className="ledger-table">
                    <thead>
                      <tr>
                        <th>Username</th>
                        <th>Email</th>
                        <th>Permission</th>
                        <th>Granted (Local)</th>
                        <th className="ledger-actions-col">Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {doc.shares.map((share) => (
                        <tr key={share.id}>
                          <td className="ledger-nowrap">
                            <span className="owner-chip">
                              <span className="owner-chip-avatar" aria-hidden="true">
                                {share.username.slice(0, 1)}
                              </span>
                              <span>{share.username}</span>
                            </span>
                          </td>
                          <td className="ledger-nowrap">{share.email}</td>
                          <td className="ledger-nowrap">
                            <PermissionBadge permission={share.permission} />
                          </td>
                          <td className="tabular ledger-date-cell">
                            {formatLocalDateTime(share.created_at)}
                          </td>
                          <td className="ledger-actions-col">
                            <button
                              type="button"
                              className="btn-danger btn-sm"
                              disabled={actionBusy}
                              onClick={() => setPendingConfirm({ type: 'revoke', share })}
                            >
                              Revoke
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </section>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(pendingConfirm)}
        title={pendingConfirm?.type === 'delete' ? 'Delete document?' : 'Revoke share access?'}
        message={
          pendingConfirm?.type === 'delete'
            ? `Delete "${doc.title}"? All active shares will be revoked immediately.`
            : pendingConfirm?.share
              ? `Revoke access for ${pendingConfirm.share.username}? They will lose access immediately.`
              : ''
        }
        confirmLabel={pendingConfirm?.type === 'delete' ? 'Delete' : 'Revoke'}
        busy={actionBusy}
        onCancel={() => setPendingConfirm(null)}
        onConfirm={() => {
          if (pendingConfirm?.type === 'delete') {
            executeDeleteDocument();
          } else if (pendingConfirm?.type === 'revoke' && pendingConfirm.share) {
            executeRevoke(pendingConfirm.share);
          }
        }}
      />
    </>
  );
}
