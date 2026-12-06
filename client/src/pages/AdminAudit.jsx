import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { apiFetch } from '../api.js';
import { AuditCheckIcon } from '../components/Icons.jsx';
import { EmptyState, LoadingState, StatusMessage } from '../components/UiFeedback.jsx';
import { WaveInput } from '../components/WaveInput.jsx';
import { formatLocalDateTime } from '../utils/format.js';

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

  const [logs, setLogs] = useState([]);
  const [actionFilter, setActionFilter] = useState('');
  const [usernameFilter, setUsernameFilter] = useState('');
  const [appliedFilters, setAppliedFilters] = useState({ action: '', username: '' });
  const [page, setPage] = useState(1);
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
      const data = await apiFetch(`/api/audit?${qs.toString()}`);
      setLogs(data.logs || []);
      setPerPage(data.per_page || 50);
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
  }, [appliedFilters, page, navigate]);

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
      <div className="page-header">
        <div>
          <h1 className="page-title">Admin Audit Log</h1>
          <p className="page-subtitle">
            Global immutable event stream with SHA-256 hash-chain integrity verification.
          </p>
        </div>
        <button type="button" disabled={verifying} onClick={handleVerifyChain}>
          <AuditCheckIcon size={16} />
          <span>{verifying ? 'Verifying...' : 'Verify chain'}</span>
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
            <table>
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
                {logs.map((row) => (
                  <tr key={row.id}>
                    <td className="mono">{row.id}</td>
                    <td className="tabular">{formatLocalDateTime(row.occurred_at)}</td>
                    <td>{row.actor_username || 'unknown'}</td>
                    <td>
                      <span className={`badge badge-action-${row.action}`}>{row.action}</span>
                    </td>
                    <td>
                      {row.document_id ? (
                        <Link to={`/documents/${encodeURIComponent(row.document_id)}`}>
                          {row.document_title || row.document_id}
                        </Link>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td>{row.target_username || '—'}</td>
                    <td className="mono">{row.ip || '—'}</td>
                    <td className="mono">
                      {row.details && Object.keys(row.details).length > 0
                        ? JSON.stringify(row.details)
                        : '—'}
                    </td>
                  </tr>
                ))}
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
      </section>
    </>
  );
}
