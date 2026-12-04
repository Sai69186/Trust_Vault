import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { apiFetch } from '../api.js';
import { DownloadIcon, EyeIcon, FileDocIcon } from '../components/Icons.jsx';
import {
  EmptyState,
  LoadingState,
  PermissionBadge,
  StatusMessage,
} from '../components/UiFeedback.jsx';
import { formatLocalDateTime } from '../utils/format.js';

export function SharedWithMe() {
  const navigate = useNavigate();

  const [documents, setDocuments] = useState([]);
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

        {loading ? (
          <LoadingState message="Loading shared documents..." />
        ) : documents.length === 0 ? (
          <EmptyState
            title="Nothing shared with you yet"
            description="Documents shared with your account will appear here."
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
                {documents.map((doc) => (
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
                          href={`/api/documents/${encodeURIComponent(doc.id)}/view`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="btn btn-sm"
                        >
                          <EyeIcon size={14} />
                          <span>View</span>
                        </a>
                        {doc.my_permission === 'download' && (
                          <a
                            href={`/api/documents/${encodeURIComponent(doc.id)}/download`}
                            className="btn btn-secondary btn-sm"
                          >
                            <DownloadIcon size={14} />
                            <span>Download</span>
                          </a>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
