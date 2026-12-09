import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { apiFetch } from '../api.js';
import { AuditCheckIcon } from '../components/Icons.jsx';
import {
  EmptyState,
  LoadingState,
  PermissionBadge,
  StatusMessage,
} from '../components/UiFeedback.jsx';
import { WaveInput } from '../components/WaveInput.jsx';
import { formatAuditDetails, formatLocalDateTime } from '../utils/format.js';

const ACTIONS = [
  'upload',
  'share',
  'revoke',
  'view',
  'download',
  'delete',
  'login',
  'login_failed',
  'logout',
  'access_denied',
];

export function AdminAudit() {
  const navigate = useNavigate();

  const [activeTab, setActiveTab] = useState('events'); // 'events' | 'shares'
  const [logs, setLogs] = useState([]);
  const [shares, setShares] = useState([]);
  const [actionFilter, setActionFilter] = useState('');
  const [usernameFilter, setUsernameFilter] = useState('');
  const [appliedFilters, setAppliedFilters] = useState({ action: '', username: '' });
  const [page, setPage] = useState(1);
  const [sharesPage, setSharesPage] = useState(1);
  const [perPage, setPerPage] = useState(50);

  const [loading, setLoading] = useState(true);
  const [pageStatus, setPageStatus] = useState(null);
  const [error, setError] = useState('');

  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState(null);

  const loadAudit = useCallback(async () => {
    setLoading(true);
    setPageStatus(null);
    setError('');
    try {
      const qs = new URLSearchParams({
        action: appliedFilters.action,
        username: appliedFilters.username,
        page: String(page),
      });
      const [auditData, sharesData] = await Promise.all([
        apiFetch(`/api/audit?${qs.toString()}`),
        apiFetch(`/api/audit/shares?page=${sharesPage}`).catch((err) => {
          if (err.status === 401 || err.status === 403 || err.status === 404) {
            throw err;
          }
          return { shares: [] };
        }),
      ]);
      setLogs(auditData.logs || []);
      setShares(sharesData.shares || []);
      setPerPage(auditData.per_page || 50);
    } catch (err) {
      if (err.status === 401) {
        navigate('/login', { replace: true });
        return;
      }
      if (err.status === 403 || err.status === 404) {
        setPageStatus(err.status);
      } else {
        setError(err.message);
      }
    } finally {
      setLoading(false);
    }
  }, [appliedFilters, page, sharesPage, navigate]);

  useEffect(() => {
    loadAudit();
  }, [loadAudit]);

  function handleApplyFilters(e) {
    e.preventDefault();
    setPage(1);
    setAppliedFilters({
      action: actionFilter,
      username: usernameFilter.trim(),
    });
  }

  function handleResetFilters() {
    setActionFilter('');
    setUsernameFilter('');
    setPage(1);
    setAppliedFilters({ action: '', username: '' });
  }

  async function handleVerifyChain() {
    setVerifying(true);
    setError('');
    try {
      const res = await apiFetch('/api/audit/verify');
      setVerifyResult(res);
    } catch (err) {
      if (err.status === 401) {
        navigate('/login', { replace: true });
        return;
      }
      setError(err.message);
    } finally {
      setVerifying(false);
    }
  }

  if (pageStatus === 404) {
    return (
      <section className="card">
        <h1>Not found</h1>
        <p className="muted">The requested page does not exist.</p>
      </section>
    );
  }

  if (pageStatus === 403) {
    return (
      <section className="card">
        <h1>You don&apos;t have permission</h1>
        <p className="muted">Administrator access is required.</p>
      </section>
    );
  }

  return (
    <>
      <header className="workbench-header">
        <div>
          <h1 className="workbench-header-title">Admin Audit Log</h1>
        </div>
        <div className="workbench-header-right">
          <div className="wb-metric-strip">
            <span className="wb-metric-pill">
              Events <strong>{logs.length}</strong>
            </span>
            <span className="wb-metric-pill">
              Member Shares <strong>{shares.length}</strong>
            </span>
          </div>
          <button type="button" disabled={verifying} onClick={handleVerifyChain}>
            <AuditCheckIcon size={16} />
            <span>{verifying ? 'Verifying...' : 'Verify chain'}</span>
          </button>
        </div>
      </header>

      <div className="workbench-tabs" role="tablist" aria-label="Admin audit views">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'events'}
          className={`filter-pill workbench-tab ${activeTab === 'events' ? 'workbench-tab--active' : ''}`}
          onClick={() => setActiveTab('events')}
        >
          All Events ({logs.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'shares'}
          className={`filter-pill workbench-tab ${activeTab === 'shares' ? 'workbench-tab--active' : ''}`}
          onClick={() => setActiveTab('shares')}
        >
          Shared Across Members ({shares.length})
        </button>
      </div>

      <section className="card">
        <StatusMessage type="error" message={error} onDismiss={() => setError('')} />

        {verifyResult && (
          <StatusMessage
            type={verifyResult.ok ? 'success' : 'error'}
            message={
              verifyResult.ok
                ? `OK — SHA-256 hash chain verified across ${verifyResult.checked} rows.`
                : `FAILED — Chain broken at audit row id=${verifyResult.firstBadId} (checked ${verifyResult.checked} rows).`
            }
            onDismiss={() => setVerifyResult(null)}
          />
        )}

        {activeTab === 'shares' ? (
          <>
            {loading ? (
              <LoadingState message="Loading shared documents across members..." />
            ) : shares.length === 0 ? (
              <EmptyState
                title="No shared documents found"
                description="Document shares created by members will appear here."
              />
            ) : (
              <div className="table-wrap">
                <table className="ledger-table">
                  <thead>
                    <tr>
                      <th>Document</th>
                      <th>Owner</th>
                      <th>Shared With</th>
                      <th>Permission</th>
                      <th>Status</th>
                      <th>Shared (Local)</th>
                      <th className="ledger-actions-col">Audit</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shares.map((row) => (
                      <tr key={row.id}>
                        <td>
                          {row.document_deleted ? (
                            <span className="muted" title={row.document_title}>
                              {row.document_title}
                            </span>
                          ) : (
                            <Link
                              to={`/documents/${encodeURIComponent(row.document_id)}/audit`}
                              className="doc-title-cell"
                              title={row.document_title}
                            >
                              <span className="doc-title-text">{row.document_title}</span>
                            </Link>
                          )}
                        </td>
                        <td className="ledger-nowrap">
                          <span className="owner-chip">
                            <span className="owner-chip-avatar" aria-hidden="true">
                              {(row.owner_username || '?').slice(0, 1)}
                            </span>
                            <span>{row.owner_username}</span>
                          </span>
                        </td>
                        <td className="ledger-nowrap">
                          <span className="owner-chip">
                            <span className="owner-chip-avatar" aria-hidden="true">
                              {(row.shared_with_username || '?').slice(0, 1)}
                            </span>
                            <span>{row.shared_with_username}</span>
                          </span>
                        </td>
                        <td className="ledger-nowrap">
                          <PermissionBadge permission={row.permission} />
                        </td>
                        <td className="ledger-nowrap">
                          <span
                            className={`share-status-pill ${row.revoked_at ? '' : 'share-status-pill--shared'}`}
                          >
                            {row.revoked_at ? 'Revoked' : 'Active'}
                          </span>
                        </td>
                        <td className="tabular ledger-date-cell">
                          {formatLocalDateTime(row.created_at)}
                        </td>
                        <td className="ledger-actions-col">
                          {row.document_deleted ? (
                            <span className="share-status-pill">Deleted</span>
                          ) : (
                            <div className="table-actions">
                              <Link
                                to={`/documents/${encodeURIComponent(row.document_id)}/audit`}
                                className="btn btn-secondary btn-sm"
                              >
                                <AuditCheckIcon size={14} />
                                <span>Audit</span>
                              </Link>
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <nav className="pagination-bar" aria-label="Shared documents audit pagination">
              <span className="muted">Showing page {sharesPage}</span>
              <div className="pagination-controls">
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={loading || sharesPage <= 1}
                  onClick={() => setSharesPage((p) => Math.max(1, p - 1))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={loading || shares.length < perPage}
                  onClick={() => setSharesPage((p) => p + 1)}
                >
                  Next
                </button>
              </div>
            </nav>
          </>
        ) : (
          <>
            <div className="filter-pills" role="group" aria-label="Quick action filter">
              <button
                type="button"
                className={`filter-pill ${appliedFilters.action === '' ? 'filter-pill--active' : ''}`}
                onClick={() => {
                  setActionFilter('');
                  setPage(1);
                  setAppliedFilters((prev) => ({ ...prev, action: '' }));
                }}
              >
                All actions
              </button>
              {['upload', 'share', 'revoke', 'view', 'download', 'delete', 'access_denied'].map(
                (act) => (
                  <button
                    key={act}
                    type="button"
                    className={`filter-pill ${appliedFilters.action === act ? 'filter-pill--active' : ''}`}
                    onClick={() => {
                      setActionFilter(act);
                      setPage(1);
                      setAppliedFilters((prev) => ({ ...prev, action: act }));
                    }}
                  >
                    {act}
                  </button>
                )
              )}
            </div>

            <form onSubmit={handleApplyFilters} className="row filter-row">
              <div className="form-group">
                <label htmlFor="audit-action-filter">Action</label>
                <select
                  id="audit-action-filter"
                  value={actionFilter}
                  onChange={(e) => setActionFilter(e.target.value)}
                >
                  <option value="">All actions</option>
                  {ACTIONS.map((act) => (
                    <option key={act} value={act}>
                      {act}
                    </option>
                  ))}
                </select>
              </div>

              <div className="form-group">
                <WaveInput
                  id="audit-username-filter"
                  label="Username"
                  value={usernameFilter}
                  onChange={(e) => setUsernameFilter(e.target.value)}
                />
              </div>

              <button type="submit" disabled={loading}>
                Filter
              </button>
              <button
                type="button"
                className="btn-secondary"
                disabled={loading}
                onClick={handleResetFilters}
              >
                Reset
              </button>
            </form>

            {loading ? (
              <LoadingState message="Loading global audit log..." />
            ) : logs.length === 0 ? (
              <EmptyState
                title="No matching audit entries found"
                description="Try clearing or adjusting the filters above."
              />
            ) : (
              <div className="table-wrap">
                <table className="ledger-table ledger-table--audit">
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Time (Local)</th>
                      <th>Actor</th>
                      <th>Action</th>
                      <th>Document</th>
                      <th>Target User</th>
                      <th>IP</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {logs.map((row) => {
                      const detailItems = formatAuditDetails(row.details);
                      return (
                        <tr key={row.id}>
                          <td className="mono">{row.id}</td>
                          <td className="tabular ledger-date-cell">
                            {formatLocalDateTime(row.occurred_at)}
                          </td>
                          <td>
                            <span className="owner-chip">
                              <span className="owner-chip-avatar" aria-hidden="true">
                                {(row.actor_username || '?').slice(0, 1)}
                              </span>
                              <span>{row.actor_username || 'unknown'}</span>
                            </span>
                          </td>
                          <td>
                            <span className={`badge badge-action-${row.action}`}>{row.action}</span>
                          </td>
                          <td>
                            {row.document_id ? (
                              <Link
                                to={`/documents/${encodeURIComponent(row.document_id)}/audit`}
                                title="View document audit log"
                              >
                                {row.document_title || row.document_id}
                              </Link>
                            ) : (
                              '—'
                            )}
                          </td>
                          <td>{row.target_username || '—'}</td>
                          <td className="mono">{row.ip || '—'}</td>
                          <td>
                            {detailItems.length > 0 ? (
                              <div className="detail-chips" title={JSON.stringify(row.details)}>
                                {detailItems.map((item) => (
                                  <span key={item.key} className="detail-chip">
                                    <strong>{item.key}:</strong> {item.value}
                                  </span>
                                ))}
                              </div>
                            ) : (
                              '—'
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            <nav className="pagination-bar" aria-label="Audit pagination">
              <span className="muted">Showing page {page}</span>
              <div className="pagination-controls">
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={loading || page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={loading || logs.length < perPage}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next
                </button>
              </div>
            </nav>
          </>
        )}
      </section>
    </>
  );
}
