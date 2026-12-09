import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { apiFetch, apiUrl } from '../api.js';
import { DownloadIcon, EyeIcon, FileDocIcon } from '../components/Icons.jsx';
import {
  CopyLinkButton,
  EmptyState,
  LoadingState,
  PermissionBadge,
  SearchInput,
  StatusMessage,
} from '../components/UiFeedback.jsx';
import { formatLocalDateTime, getFileBadgeInfo } from '../utils/format.js';

export function SharedWithMe() {
  const navigate = useNavigate();

  const [documents, setDocuments] = useState([]);
  const [search, setSearch] = useState('');
  const [permFilter, setPermFilter] = useState('all');
  const [sortBy, setSortBy] = useState('newest');
  const [viewMode, setViewMode] = useState('table'); // 'table' | 'cards'
  const [selectedId, setSelectedId] = useState(null);
  const [loading, setLoading] = useState(true);
  const [pageStatus, setPageStatus] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;

    async function loadShared() {
      try {
        const data = await apiFetch('/api/documents/shared');
        if (active) {
          setDocuments(data.documents || []);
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

    loadShared();
    return () => {
      active = false;
    };
  }, [navigate]);

  const filteredDocuments = useMemo(() => {
    const query = search.trim().toLowerCase();
    const filtered = documents.filter((doc) => {
      if (permFilter !== 'all' && doc.my_permission !== permFilter) {
        return false;
      }
      if (!query) return true;
      return (
        doc.title.toLowerCase().includes(query) || doc.owner_username.toLowerCase().includes(query)
      );
    });

    return [...filtered].sort((a, b) => {
      if (sortBy === 'title') return a.title.localeCompare(b.title);
      if (sortBy === 'owner') return a.owner_username.localeCompare(b.owner_username);
      return new Date(b.created_at) - new Date(a.created_at);
    });
  }, [documents, search, permFilter, sortBy]);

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

  const viewOnlyCount = documents.filter((d) => d.my_permission === 'view').length;
  const downloadCount = documents.filter((d) => d.my_permission === 'download').length;
  const activeDoc =
    filteredDocuments.find((d) => d.id === selectedId) || filteredDocuments[0] || null;
  const activeBadge = activeDoc ? getFileBadgeInfo(activeDoc.mime_type, activeDoc.title) : null;

  return (
    <>
      <header className="workbench-header">
        <div>
          <h1 className="workbench-header-title">Shared With Me</h1>
        </div>
      </header>

      {!loading && documents.length > 0 && (
        <section className="stats-strip" aria-label="Shared document summary">
          <div className="stat-card">
            <div>
              <div className="stat-label">Shared With You</div>
              <div className="stat-value">{documents.length}</div>
              <div className="stat-caption">Active accessible files</div>
            </div>
            <span className="stat-icon-badge" aria-hidden="true">
              <FileDocIcon size={18} />
            </span>
          </div>

          <div className="stat-card">
            <div>
              <div className="stat-label">Downloadable</div>
              <div className="stat-value">{downloadCount}</div>
              <div className="stat-caption">Preview &amp; save allowed</div>
            </div>
            <span className="stat-icon-badge" aria-hidden="true">
              <DownloadIcon size={18} />
            </span>
          </div>

          <div className="stat-card">
            <div>
              <div className="stat-label">View-Only</div>
              <div className="stat-value">{viewOnlyCount}</div>
              <div className="stat-caption">Inline preview access</div>
            </div>
            <span className="stat-icon-badge" aria-hidden="true">
              <EyeIcon size={18} />
            </span>
          </div>
        </section>
      )}

      <div className="workbench-split">
        <section className="card">
          <StatusMessage type="error" message={error} onDismiss={() => setError('')} />

          {!loading && documents.length > 0 && (
            <div className="toolbar-row">
              <SearchInput
                id="shared-docs-search"
                label="Search shared documents"
                value={search}
                onChange={setSearch}
                placeholder="Search by title or owner..."
              />
              <div className="toolbar-controls">
                <div className="filter-pills" role="group" aria-label="Filter by permission">
                  {['all', 'view', 'download'].map((lvl) => (
                    <button
                      key={lvl}
                      type="button"
                      className={`filter-pill ${permFilter === lvl ? 'filter-pill--active' : ''}`}
                      aria-pressed={permFilter === lvl}
                      onClick={() => setPermFilter(lvl)}
                    >
                      {lvl === 'all' ? 'All levels' : lvl}
                    </button>
                  ))}
                </div>
                <label htmlFor="shared-docs-sort" className="sr-only">
                  Sort shared documents
                </label>
                <select
                  id="shared-docs-sort"
                  className="toolbar-select"
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value)}
                >
                  <option value="newest">Newest first</option>
                  <option value="title">Title (A–Z)</option>
                  <option value="owner">Owner (A–Z)</option>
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
            <LoadingState message="Loading shared documents..." />
          ) : documents.length === 0 ? (
            <EmptyState
              title="Nothing shared with you yet"
              description="Documents shared with your account will appear here."
            />
          ) : filteredDocuments.length === 0 ? (
            <EmptyState
              title="No matching shared documents"
              description="Adjust your search query or permission filter."
              action={
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => {
                    setSearch('');
                    setPermFilter('all');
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
                        <PermissionBadge permission={doc.my_permission} />
                      </div>
                      <h3 className="doc-bento-title">
                        <Link to={`/documents/${doc.id}`}>{doc.title}</Link>
                      </h3>
                    </div>

                    <div className="doc-bento-meta">
                      <span className="owner-chip">
                        <span className="owner-chip-avatar" aria-hidden="true">
                          {doc.owner_username.slice(0, 1)}
                        </span>
                        <span>{doc.owner_username}</span>
                      </span>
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
                      {doc.my_permission === 'download' && (
                        <a
                          href={apiUrl(`/api/documents/${encodeURIComponent(doc.id)}/download`)}
                          className="btn btn-secondary btn-sm"
                        >
                          <DownloadIcon size={14} />
                          <span>Download</span>
                        </a>
                      )}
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
                    <th>Owner</th>
                    <th>Permission</th>
                    <th>Created (Local)</th>
                    <th className="ledger-actions-col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredDocuments.map((doc) => {
                    const typeBadge = getFileBadgeInfo(doc.mime_type, doc.title);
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
                          <span className="owner-chip">
                            <span className="owner-chip-avatar" aria-hidden="true">
                              {doc.owner_username.slice(0, 1)}
                            </span>
                            <span>{doc.owner_username}</span>
                          </span>
                        </td>
                        <td className="ledger-nowrap">
                          <PermissionBadge permission={doc.my_permission} />
                        </td>
                        <td className="tabular ledger-date-cell">
                          {formatLocalDateTime(doc.created_at)}
                        </td>
                        <td className="ledger-actions-col">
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
                            {doc.my_permission === 'download' && (
                              <a
                                href={apiUrl(
                                  `/api/documents/${encodeURIComponent(doc.id)}/download`
                                )}
                                className="btn btn-secondary btn-sm"
                              >
                                <DownloadIcon size={14} />
                                <span>Download</span>
                              </a>
                            )}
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
          <aside className="card workbench-inspector" aria-label="Shared document inspector">
            <div className="inspector-panel-head">
              <div>
                <span className={`file-type-chip file-type-chip--${activeBadge.tone}`}>
                  {activeBadge.label}
                </span>
                <h2 className="inspector-panel-title" style={{ marginTop: '0.45rem' }}>
                  Selected: {activeDoc.title}
                </h2>
              </div>
              <PermissionBadge permission={activeDoc.my_permission} />
            </div>

            <div className="inspector-kv-list">
              <div>
                <div className="metadata-label">Shared By</div>
                <div className="metadata-value">{activeDoc.owner_username}</div>
              </div>
              <div>
                <div className="metadata-label">Permission</div>
                <div className="metadata-value">{activeDoc.my_permission}</div>
              </div>
              <div>
                <div className="metadata-label">Created (Local)</div>
                <div className="metadata-value tabular">
                  {formatLocalDateTime(activeDoc.created_at)}
                </div>
              </div>
              <div>
                <div className="metadata-label">Download Access</div>
                <div className="metadata-value">
                  {activeDoc.my_permission === 'download' ? 'Allowed' : 'View-only'}
                </div>
              </div>
            </div>

            <div className="inspector-actions">
              <a
                href={apiUrl(`/api/documents/${encodeURIComponent(activeDoc.id)}/view`)}
                target="_blank"
                rel="noopener noreferrer"
                className="btn btn-sm"
              >
                <EyeIcon size={14} />
                <span>Open Preview</span>
              </a>
              {activeDoc.my_permission === 'download' && (
                <a
                  href={apiUrl(`/api/documents/${encodeURIComponent(activeDoc.id)}/download`)}
                  className="btn btn-secondary btn-sm"
                >
                  <DownloadIcon size={14} />
                  <span>Save File</span>
                </a>
              )}
              <Link to={`/documents/${activeDoc.id}`} className="btn btn-secondary btn-sm">
                Full Record
              </Link>
              <CopyLinkButton path={`/documents/${activeDoc.id}`} />
            </div>
          </aside>
        )}
      </div>
    </>
  );
}
