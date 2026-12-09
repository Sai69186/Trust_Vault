import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { apiFetch, apiUrl } from '../api.js';
import {
  AuditCheckIcon,
  EyeIcon,
  FileDocIcon,
  ShieldLockIcon,
  UploadCloudIcon,
} from '../components/Icons.jsx';
import { UploadButtonContent } from '../components/UploadButton.jsx';
import {
  CopyLinkButton,
  EmptyState,
  LoadingState,
  PermissionBadge,
  SearchInput,
  StatusMessage,
} from '../components/UiFeedback.jsx';
import {
  formatAuditDetails,
  formatFileSize,
  formatLocalDateTime,
  getFileBadgeInfo,
} from '../utils/format.js';

export function MyDocuments() {
  const navigate = useNavigate();

  const [documents, setDocuments] = useState([]);
  const [recentLogs, setRecentLogs] = useState([]);
  const [search, setSearch] = useState('');
  const [shareFilter, setShareFilter] = useState('all');
  const [sortBy, setSortBy] = useState('newest');
  const [viewMode, setViewMode] = useState('table'); // 'table' | 'cards'
  const [activeTab, setActiveTab] = useState('inventory'); // 'inventory' | 'activity'
  const [selectedId, setSelectedId] = useState(null);
  const [loading, setLoading] = useState(true);
  const [pageStatus, setPageStatus] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;

    async function loadDashboard() {
      try {
        const [docsData, auditData] = await Promise.all([
          apiFetch('/api/documents/mine'),
          apiFetch('/api/audit/mine').catch(() => null),
        ]);

        if (!active) return;
        setDocuments(Array.isArray(docsData?.documents) ? docsData.documents : []);
        setRecentLogs(Array.isArray(auditData?.logs) ? auditData.logs : []);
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

    loadDashboard();
    return () => {
      active = false;
    };
  }, [navigate]);

  const filteredDocuments = useMemo(() => {
    const query = search.trim().toLowerCase();
    const filtered = documents.filter((d) => {
      const shareCount = Number(d.share_count || 0);
      if (shareFilter === 'shared' && shareCount === 0) return false;
      if (shareFilter === 'private' && shareCount > 0) return false;
      if (!query) return true;
      return d.title.toLowerCase().includes(query);
    });

    return [...filtered].sort((a, b) => {
      if (sortBy === 'title') return a.title.localeCompare(b.title);
      if (sortBy === 'largest') return Number(b.size_bytes || 0) - Number(a.size_bytes || 0);
      if (sortBy === 'oldest') return new Date(a.created_at) - new Date(b.created_at);
      return new Date(b.created_at) - new Date(a.created_at);
    });
  }, [documents, search, shareFilter, sortBy]);

  const formatBreakdown = useMemo(() => {
    const counts = new Map();
    for (const doc of documents) {
      const info = getFileBadgeInfo(doc.mime_type, doc.title);
      counts.set(info.label, (counts.get(info.label) || 0) + 1);
    }
    return Array.from(counts.entries())
      .map(([label, count]) => ({
        label,
        count,
        pct: documents.length > 0 ? Math.round((count / documents.length) * 100) : 0,
      }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 4);
  }, [documents]);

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
        <p className="muted">You are not authorized to view this resource.</p>
      </section>
    );
  }

  const totalShares = documents.reduce((sum, d) => sum + Number(d.share_count || 0), 0);
  const totalBytes = documents.reduce((sum, d) => sum + Number(d.size_bytes || 0), 0);
  const sharedDocCount = documents.filter((d) => Number(d.share_count || 0) > 0).length;
  const privateDocCount = documents.length - sharedDocCount;
  const sharedPct =
    documents.length > 0 ? Math.round((sharedDocCount / documents.length) * 100) : 0;

  const activeDoc =
    filteredDocuments.find((d) => d.id === selectedId) || filteredDocuments[0] || null;
  const activeDocBadge = activeDoc ? getFileBadgeInfo(activeDoc.mime_type, activeDoc.title) : null;
  const activeDocShares = activeDoc ? Number(activeDoc.share_count || 0) : 0;
  const inspectorLogs = activeDoc
    ? recentLogs.filter((ev) => ev.document_id === activeDoc.id)
    : recentLogs;

  return (
    <>
      <header className="workbench-header">
        <div>
          <h1 className="workbench-header-title">My Documents</h1>
        </div>

        <div className="workbench-header-right">
          <Link to="/upload" className="tv-upload-btn">
            <UploadButtonContent label="Upload Document" />
          </Link>
        </div>
      </header>

      {!loading && documents.length > 0 && (
        <section className="stats-strip" aria-label="Document summary">
          <div className="stat-card">
            <div>
              <div className="stat-label">Total Files</div>
              <div className="stat-value">{documents.length}</div>
              <div className="stat-caption">{formatBreakdown.length} formats stored</div>
            </div>
            <span className="stat-icon-badge" aria-hidden="true">
              <FileDocIcon size={18} />
            </span>
          </div>

          <div className="stat-card">
            <div>
              <div className="stat-label">Shared</div>
              <div className="stat-value">{sharedDocCount}</div>
              <div className="stat-caption">
                {totalShares} active {totalShares === 1 ? 'grant' : 'grants'}
              </div>
            </div>
            <span className="stat-icon-badge" aria-hidden="true">
              <EyeIcon size={18} />
            </span>
          </div>

          <div className="stat-card">
            <div>
              <div className="stat-label">Private</div>
              <div className="stat-value">{privateDocCount}</div>
              <div className="stat-caption">Owner access only</div>
            </div>
            <span className="stat-icon-badge" aria-hidden="true">
              <ShieldLockIcon size={18} />
            </span>
          </div>

          <div className="stat-card">
            <div>
              <div className="stat-label">Storage Used</div>
              <div className="stat-value">{formatFileSize(totalBytes)}</div>
              <div className="stat-caption">{sharedPct}% shared</div>
            </div>
            <span className="stat-icon-badge" aria-hidden="true">
              <UploadCloudIcon size={18} />
            </span>
          </div>
        </section>
      )}

      <div className="workbench-tabs" role="tablist" aria-label="Vault views">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'inventory'}
          className={`filter-pill workbench-tab ${activeTab === 'inventory' ? 'workbench-tab--active' : ''}`}
          onClick={() => setActiveTab('inventory')}
        >
          Vault Inventory ({documents.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'activity'}
          className={`filter-pill workbench-tab ${activeTab === 'activity' ? 'workbench-tab--active' : ''}`}
          onClick={() => setActiveTab('activity')}
        >
          Vault Activity Feed ({recentLogs.length})
        </button>
      </div>

      {activeTab === 'activity' ? (
        <section className="card">
          <div className="header-row">
            <div>
              <h2>Owned Document Activity</h2>
              <p className="page-subtitle">
                Every upload, share, revocation, view, download, and refused probe across your
                documents.
              </p>
            </div>
          </div>
          {recentLogs.length === 0 ? (
            <EmptyState
              title="No activity recorded yet"
              description="Uploads, shares, views, and downloads on your files appear here automatically."
            />
          ) : (
            <div className="table-wrap">
              <table className="ledger-table ledger-table--audit">
                <thead>
                  <tr>
                    <th>Time (Local)</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Document</th>
                    <th>Target</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {recentLogs.map((row) => {
                    const detailItems = formatAuditDetails(row.details);
                    return (
                      <tr key={row.id}>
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
                          <Link to={`/documents/${encodeURIComponent(row.document_id)}/audit`}>
                            {row.document_title || row.document_id}
                          </Link>
                        </td>
                        <td>{row.target_username || '—'}</td>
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
        </section>
      ) : (
        <div className="workbench-split">
          <section className="card">
            <StatusMessage type="error" message={error} onDismiss={() => setError('')} />

            {!loading && documents.length > 0 && (
              <div className="toolbar-row">
                <SearchInput
                  id="my-docs-search"
                  label="Search my documents"
                  value={search}
                  onChange={setSearch}
                  placeholder="Search by document title..."
                />
                <div className="toolbar-controls">
                  <div className="filter-pills" role="group" aria-label="Filter by sharing status">
                    {[
                      { key: 'all', label: 'All' },
                      { key: 'shared', label: 'Shared' },
                      { key: 'private', label: 'Private' },
                    ].map((opt) => (
                      <button
                        key={opt.key}
                        type="button"
                        className={`filter-pill ${shareFilter === opt.key ? 'filter-pill--active' : ''}`}
                        aria-pressed={shareFilter === opt.key}
                        onClick={() => setShareFilter(opt.key)}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                  <label htmlFor="my-docs-sort" className="sr-only">
                    Sort documents
                  </label>
                  <select
                    id="my-docs-sort"
                    className="toolbar-select"
                    value={sortBy}
                    onChange={(e) => setSortBy(e.target.value)}
                  >
                    <option value="newest">Newest first</option>
                    <option value="oldest">Oldest first</option>
                    <option value="title">Title (A–Z)</option>
                    <option value="largest">Largest first</option>
                  </select>
                  <div className="view-switcher" role="group" aria-label="Layout mode">
                    <button
                      type="button"
                      className={`filter-pill view-toggle-btn ${viewMode === 'table' ? 'view-toggle-btn--active' : ''}`}
                      aria-pressed={viewMode === 'table'}
                      onClick={() => setViewMode('table')}
                    >
                      Ledger
                    </button>
                    <button
                      type="button"
                      className={`filter-pill view-toggle-btn ${viewMode === 'cards' ? 'view-toggle-btn--active' : ''}`}
                      aria-pressed={viewMode === 'cards'}
                      onClick={() => setViewMode('cards')}
                    >
                      Cards
                    </button>
                  </div>
                </div>
              </div>
            )}

            {loading ? (
              <LoadingState message="Loading your documents..." />
            ) : documents.length === 0 ? (
              <EmptyState
                title="No documents uploaded yet"
                description="Upload a document to store it securely and share it with others."
                action={
                  <Link to="/upload" className="tv-upload-btn">
                    <UploadButtonContent label="Upload Document" />
                  </Link>
                }
              />
            ) : filteredDocuments.length === 0 ? (
              <EmptyState
                title="No matching documents"
                description="Adjust your search query or sharing filter."
                action={
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => {
                      setSearch('');
                      setShareFilter('all');
                    }}
                  >
                    Reset filters
                  </button>
                }
              />
            ) : viewMode === 'cards' ? (
              <div className="doc-bento-grid">
                {filteredDocuments.map((doc) => {
                  const typeBadge = getFileBadgeInfo(doc.mime_type, doc.title);
                  const shareCount = Number(doc.share_count || 0);
                  const isSelected = activeDoc?.id === doc.id;
                  return (
                    <article
                      key={doc.id}
                      className={`doc-bento-card ${isSelected ? 'doc-bento-card--selected' : ''}`}
                      onClick={() => setSelectedId(doc.id)}
                    >
                      <div>
                        <div className="doc-bento-top">
                          <span className={`file-type-chip file-type-chip--${typeBadge.tone}`}>
                            {typeBadge.label}
                          </span>
                          <span
                            className={`share-status-pill ${shareCount > 0 ? 'share-status-pill--shared' : ''}`}
                          >
                            {shareCount > 0
                              ? `${shareCount} active ${shareCount === 1 ? 'share' : 'shares'}`
                              : 'Private'}
                          </span>
                        </div>
                        <h3 className="doc-bento-title">
                          <Link to={`/documents/${doc.id}`}>{doc.title}</Link>
                        </h3>
                      </div>

                      <div className="doc-bento-meta">
                        <span className="tabular">{formatFileSize(doc.size_bytes)}</span>
                        <span className="tabular">{formatLocalDateTime(doc.created_at)}</span>
                      </div>

                      <div className="table-actions">
                        <Link to={`/documents/${doc.id}`} className="btn btn-secondary btn-sm">
                          Details
                        </Link>
                        <a
                          href={apiUrl(`/api/documents/${encodeURIComponent(doc.id)}/view`)}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="btn btn-sm"
                        >
                          <EyeIcon size={14} />
                          <span>View</span>
                        </a>
                      </div>
                    </article>
                  );
                })}
              </div>
            ) : (
              <div className="table-wrap">
                <table className="ledger-table">
                  <thead>
                    <tr>
                      <th>Title</th>
                      <th>Permission</th>
                      <th>Size</th>
                      <th>Access</th>
                      <th className="ledger-actions-col">Quick Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredDocuments.map((doc) => {
                      const typeBadge = getFileBadgeInfo(doc.mime_type, doc.title);
                      const shareCount = Number(doc.share_count || 0);
                      const isSelected = activeDoc?.id === doc.id;
                      return (
                        <tr
                          key={doc.id}
                          className={isSelected ? 'wb-row--selected' : ''}
                          onClick={() => setSelectedId(doc.id)}
                        >
                          <td>
                            <Link
                              to={`/documents/${doc.id}`}
                              className="doc-title-cell"
                              title={doc.title}
                            >
                              <span className={`file-type-chip file-type-chip--${typeBadge.tone}`}>
                                {typeBadge.label}
                              </span>
                              <span className="doc-title-text">{doc.title}</span>
                            </Link>
                          </td>
                          <td className="ledger-nowrap">
                            <PermissionBadge permission="owner" />
                          </td>
                          <td className="tabular ledger-nowrap">
                            {formatFileSize(doc.size_bytes)}
                          </td>
                          <td className="tabular ledger-nowrap">
                            <span
                              className={`share-status-pill ${shareCount > 0 ? 'share-status-pill--shared' : ''}`}
                            >
                              {shareCount > 0
                                ? `${shareCount} active ${shareCount === 1 ? 'share' : 'shares'}`
                                : 'Private'}
                            </span>
                          </td>
                          <td className="ledger-actions-col">
                            <div className="table-actions">
                              <Link
                                to={`/documents/${doc.id}`}
                                className="btn btn-secondary btn-sm"
                              >
                                Details
                              </Link>
                              <a
                                href={apiUrl(`/api/documents/${encodeURIComponent(doc.id)}/view`)}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="btn btn-sm"
                              >
                                <EyeIcon size={14} />
                                <span>View</span>
                              </a>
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

          {activeDoc && (
            <aside className="card workbench-inspector" aria-label="Document live inspector">
              <div className="inspector-panel-head">
                <div>
                  <span className={`file-type-chip file-type-chip--${activeDocBadge.tone}`}>
                    {activeDocBadge.label}
                  </span>
                  <h2 className="inspector-panel-title" style={{ marginTop: '0.45rem' }}>
                    Selected: {activeDoc.title}
                  </h2>
                </div>
                <PermissionBadge permission="owner" />
              </div>

              <div className="inspector-kv-list">
                <div>
                  <div className="metadata-label">File Size</div>
                  <div className="metadata-value tabular">
                    {formatFileSize(activeDoc.size_bytes)}
                  </div>
                </div>
                <div>
                  <div className="metadata-label">Sharing</div>
                  <div className="metadata-value">
                    {activeDocShares > 0
                      ? `${activeDocShares} ${activeDocShares === 1 ? 'recipient' : 'recipients'}`
                      : 'Private'}
                  </div>
                </div>
                <div>
                  <div className="metadata-label">Created (Local)</div>
                  <div className="metadata-value tabular">
                    {formatLocalDateTime(activeDoc.created_at)}
                  </div>
                </div>
                <div>
                  <div className="metadata-label">Format</div>
                  <div className="metadata-value mono">
                    {activeDoc.mime_type || activeDocBadge.label}
                  </div>
                </div>
              </div>

              <div className="inspector-actions">
                <Link to={`/documents/${activeDoc.id}`} className="btn btn-sm">
                  Manage &amp; Share
                </Link>
                <a
                  href={apiUrl(`/api/documents/${encodeURIComponent(activeDoc.id)}/view`)}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-secondary btn-sm"
                >
                  <EyeIcon size={14} />
                  <span>Preview</span>
                </a>
                <Link
                  to={`/documents/${encodeURIComponent(activeDoc.id)}/audit`}
                  className="btn btn-secondary btn-sm"
                >
                  <AuditCheckIcon size={14} />
                  <span>Audit Trail</span>
                </Link>
                <CopyLinkButton path={`/documents/${activeDoc.id}`} />
              </div>

              {inspectorLogs.length > 0 && (
                <div className="inspector-subcard">
                  <div className="inspector-subhead">
                    <span className="inspector-panel-kicker">Recent Activity</span>
                    <span className="muted tabular">{inspectorLogs.length} events</span>
                  </div>
                  <ul className="activity-feed-list">
                    {inspectorLogs.slice(0, 4).map((ev) => (
                      <li key={ev.id} className="activity-feed-item">
                        <div className="activity-feed-main">
                          <span className={`badge badge-action-${ev.action}`}>{ev.action}</span>
                          <span className="muted tabular">{ev.actor_username || 'system'}</span>
                        </div>
                        <span className="muted tabular">{formatLocalDateTime(ev.occurred_at)}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </aside>
          )}
        </div>
      )}
    </>
  );
}
