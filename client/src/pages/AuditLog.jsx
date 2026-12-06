import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { apiFetch } from '../api.js';
import { EmptyState, LoadingState, StatusMessage } from '../components/UiFeedback.jsx';
import { formatLocalDateTime } from '../utils/format.js';

export function AuditLog() {
  const { id } = useParams();
  const navigate = useNavigate();

  const [logs, setLogs] = useState([]);
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(50);
  const [loading, setLoading] = useState(true);
  const [pageStatus, setPageStatus] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;

    async function loadAudit() {
      setLoading(true);
      setPageStatus(null);
      setError('');
      try {
        const data = await apiFetch(`/api/documents/${encodeURIComponent(id)}/audit?page=${page}`);
        if (active) {
          setLogs(data.logs || []);
          setPerPage(data.per_page || 50);
        }
      } catch (err) {
        if (!active) return;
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
        if (active) {
          setLoading(false);
        }
      }
    }

    loadAudit();
    return () => {
      active = false;
    };
  }, [id, page, navigate]);

  if (pageStatus === 404) {
    return (
      <section className="card">
        <h1>Document not found</h1>
        <p className="muted">This document does not exist or you do not have access to it.</p>
        <div className="actions-bar">
          <Link to="/documents" className="btn btn-secondary">
            Back to My documents
          </Link>
        </div>
      </section>
    );
  }

  if (pageStatus === 403) {
    return (
      <section className="card">
        <h1>You don&apos;t have permission</h1>
        <p className="muted">Only the document owner or an admin can view this audit log.</p>
        <div className="actions-bar">
          <Link to={`/documents/${encodeURIComponent(id)}`} className="btn btn-secondary">
            Back to Document Details
          </Link>
        </div>
      </section>
    );
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Document Audit Log</h1>
          <p className="page-subtitle">
            Append-only SHA-256 chained history of all accesses, shares, revocations, and denials.
          </p>
        </div>
        <Link to={`/documents/${encodeURIComponent(id)}`} className="btn btn-secondary">
          Back to Details
        </Link>
      </div>

      <section className="card">
        <StatusMessage type="error" message={error} onDismiss={() => setError('')} />

        {loading ? (
          <LoadingState message="Loading audit log..." />
        ) : logs.length === 0 ? (
          <EmptyState title="No audit entries on this page" />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time (Local)</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Target User</th>
                  <th>IP</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((row) => (
                  <tr key={row.id}>
                    <td className="tabular">{formatLocalDateTime(row.occurred_at)}</td>
                    <td>{row.actor_username || 'unknown'}</td>
                    <td>
                      <span className={`badge badge-action-${row.action}`}>{row.action}</span>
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

        <nav className="pagination-bar" aria-label="Document audit pagination">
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
