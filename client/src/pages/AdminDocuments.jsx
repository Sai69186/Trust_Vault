import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { apiFetch, apiUrl } from '../api.js';
import { AuditCheckIcon, DownloadIcon, EyeIcon, FileDocIcon } from '../components/Icons.jsx';
import { EmptyState, LoadingState, SearchInput, StatusMessage } from '../components/UiFeedback.jsx';
import { formatFileSize, formatLocalDateTime, getFileBadgeInfo } from '../utils/format.js';

export function AdminDocuments() {
  const navigate = useNavigate();

  const [documents, setDocuments] = useState([]);
  const [search, setSearch] = useState('');
  const [shareFilter, setShareFilter] = useState('all'); // all | shared | private
  const [loading, setLoading] = useState(true);
  const [pageStatus, setPageStatus] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;

    async function loadAllDocuments() {
      setLoading(true);
      setPageStatus(null);
      setError('');
      try {
        const data = await apiFetch('/api/documents/all');
        if (active) {
          setDocuments(data.documents || []);
        }
      } catch (err) {
        if (!active) return;
        if (err.status === 401) {
          navigate('/admin/login', { replace: true });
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

    loadAllDocuments();
    return () => {
      active = false;
    };
  }, [navigate]);

  const filteredDocuments = useMemo(() => {
    const query = search.trim().toLowerCase();
    return documents.filter((doc) => {
      const shareCount = Number(doc.share_count || 0);
      if (shareFilter === 'shared' && shareCount === 0) return false;
      if (shareFilter === 'private' && shareCount > 0) return false;
      if (!query) return true;
      return (
        doc.title.toLowerCase().includes(query) ||
        (doc.owner_username || '').toLowerCase().includes(query)
      );
    });
  }, [documents, search, shareFilter]);

  if (pageStatus === 404) {
    return (
      <section className="card">
        <h1>Not found</h1>
        <p className="muted">The requested resource was not found.</p>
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

  const sharedDocsCount = documents.filter((d) => Number(d.share_count || 0) > 0).length;

  return (
    <>
      <header className="workbench-header">
        <div>
          <h1 className="workbench-header-title">All Documents</h1>
        </div>
        <div className="workbench-header-right">
          <div className="wb-metric-strip">
            <span className="wb-metric-pill">
              Total <strong>{documents.length}</strong>
            </span>
            <span className="wb-metric-pill">
              Shared <strong>{sharedDocsCount}</strong>
            </span>
          </div>
          <Link to="/admin/audit" className="btn btn-secondary">
            <AuditCheckIcon size={16} />
            <span>Global Audit Log</span>
          </Link>
        </div>
      </header>

      <section className="card">
        <StatusMessage type="error" message={error} onDismiss={() => setError('')} />

        <div className="workbench-toolbar">
          <SearchInput
            id="admin-docs-search"
            label="Search by title or owner"
            value={search}
            onChange={setSearch}
          />
          <div className="filter-pills" role="group" aria-label="Filter documents by share state">
            <button
              type="button"
              className={`filter-pill ${shareFilter === 'all' ? 'filter-pill--active' : ''}`}
              onClick={() => setShareFilter('all')}
            >
              All
            </button>
            <button
              type="button"
              className={`filter-pill ${shareFilter === 'shared' ? 'filter-pill--active' : ''}`}
              onClick={() => setShareFilter('shared')}
            >
              Shared
            </button>
            <button
              type="button"
              className={`filter-pill ${shareFilter === 'private' ? 'filter-pill--active' : ''}`}
              onClick={() => setShareFilter('private')}
            >
              Unshared
            </button>
          </div>
        </div>

        {loading ? (
          <LoadingState message="Loading all vault documents..." />
        ) : filteredDocuments.length === 0 ? (
          <EmptyState
            title="No documents match your filters"
            description="No active user documents found for the selected filter."
          />
        ) : (
          <div className="table-wrap">
            <table className="ledger-table">
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Owner</th>
                  <th>Shares</th>
                  <th>Size</th>
                  <th>Created (Local)</th>
                  <th className="ledger-actions-col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredDocuments.map((doc) => {
                  const typeBadge = getFileBadgeInfo(doc.mime_type, doc.title);
                  const activeShares = Number(doc.share_count || 0);
                  return (
                    <tr key={doc.id}>
                      <td>
                        <Link
                          to={`/documents/${encodeURIComponent(doc.id)}`}
                          className="doc-title-cell"
                        >
                          <span className={`file-type-chip file-type-chip--${typeBadge.tone}`}>
                            <FileDocIcon size={12} />
                            <span>{typeBadge.label}</span>
                          </span>
                          <span>{doc.title}</span>
                        </Link>
                      </td>
                      <td className="ledger-nowrap">
                        <span className="owner-chip">
                          <span className="owner-chip-avatar" aria-hidden="true">
                            {(doc.owner_username || '?').slice(0, 1)}
                          </span>
                          <span>{doc.owner_username}</span>
                        </span>
                      </td>
                      <td className="ledger-nowrap">
                        <span className={`badge ${activeShares > 0 ? 'badge-download' : ''}`}>
                          {activeShares > 0 ? `${activeShares} active` : 'Private'}
                        </span>
                      </td>
                      <td className="tabular ledger-nowrap">{formatFileSize(doc.size_bytes)}</td>
                      <td className="tabular ledger-date-cell">
                        {formatLocalDateTime(doc.created_at)}
                      </td>
                      <td className="ledger-actions-col">
                        <div className="actions-bar actions-bar--tight">
                          <a
                            href={apiUrl(`/api/documents/${encodeURIComponent(doc.id)}/view`)}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="btn btn-secondary btn-sm"
                          >
                            <EyeIcon size={14} />
                            <span>View</span>
                          </a>
                          <a
                            href={apiUrl(`/api/documents/${encodeURIComponent(doc.id)}/download`)}
                            className="btn btn-secondary btn-sm"
                          >
                            <DownloadIcon size={14} />
                            <span>Download</span>
                          </a>
                          <Link
                            to={`/documents/${encodeURIComponent(doc.id)}`}
                            className="btn btn-sm"
                          >
                            Manage Shares
                          </Link>
                          <Link
                            to={`/documents/${encodeURIComponent(doc.id)}/audit`}
                            className="btn btn-secondary btn-sm"
                          >
                            Audit
                          </Link>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
