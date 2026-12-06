import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { apiFetch, apiUrl, triggerDocumentDownload } from '../api.js';
import { HardenedPreviewModal } from '../components/HardenedPreviewModal.jsx';
import { DownloadIcon, EyeIcon, FileDocIcon } from '../components/Icons.jsx';
import {
  CopyLinkButton,
  EmptyState,
  LoadingState,
  PermissionBadge,
  SearchInput,
  StatusMessage,
} from '../components/UiFeedback.jsx';
import { formatLocalDateTime } from '../utils/format.js';

export function SharedWithMe() {
  const navigate = useNavigate();

  const [documents, setDocuments] = useState([]);
  const [search, setSearch] = useState('');
  const [permFilter, setPermFilter] = useState('all');
  const [loading, setLoading] = useState(true);
  const [pageStatus, setPageStatus] = useState(null);
  const [error, setError] = useState('');
  const [previewDoc, setPreviewDoc] = useState(null);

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
    return documents.filter((doc) => {
      if (permFilter !== 'all' && doc.my_permission !== permFilter) {
        return false;
      }
      if (!query) return true;
      return (
        doc.title.toLowerCase().includes(query) || doc.owner_username.toLowerCase().includes(query)
      );
    });
  }, [documents, search, permFilter]);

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

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Shared With Me</h1>
          <p className="page-subtitle">
            Documents shared with your account—permissions update live on every request.
          </p>
        </div>
      </div>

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
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Owner</th>
                  <th>Permission</th>
                  <th>Created (Local)</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredDocuments.map((doc) => (
                  <tr key={doc.id}>
                    <td>
                      <Link to={`/documents/${doc.id}`} className="doc-title-cell">
                        <FileDocIcon size={16} className="doc-icon" />
                        <span>{doc.title}</span>
                      </Link>
                    </td>
                    <td>{doc.owner_username}</td>
                    <td>
                      <PermissionBadge permission={doc.my_permission} />
                    </td>
                    <td className="tabular">{formatLocalDateTime(doc.created_at)}</td>
                    <td>
                      <div className="table-actions">
                        <Link to={`/documents/${doc.id}`} className="btn btn-secondary btn-sm">
                          Details
                        </Link>
                        <a
                          href={apiUrl(`/api/documents/${encodeURIComponent(doc.id)}/view`)}
                          className="btn btn-sm"
                          onClick={(e) => {
                            e.preventDefault();
                            setPreviewDoc(doc);
                          }}
                        >
                          <EyeIcon size={14} />
                          <span>View</span>
                        </a>
                        {doc.my_permission === 'download' && (
                          <a
                            href={apiUrl(`/api/documents/${encodeURIComponent(doc.id)}/download`)}
                            className="btn btn-secondary btn-sm"
                            onClick={async (e) => {
                              e.preventDefault();
                              setError('');
                              try {
                                await triggerDocumentDownload(doc.id, doc.title);
                              } catch (err) {
                                if (err.status === 401) {
                                  navigate('/login', { replace: true });
                                } else {
                                  setError(err.message);
                                }
                              }
                            }}
                          >
                            <DownloadIcon size={14} />
                            <span>Download</span>
                          </a>
                        )}
                        <CopyLinkButton path={`/documents/${doc.id}`} />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <HardenedPreviewModal documentItem={previewDoc} onClose={() => setPreviewDoc(null)} />
    </>
  );
}
