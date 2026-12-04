import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { apiFetch } from '../api.js';
import { FileDocIcon } from '../components/Icons.jsx';
import {
  EmptyState,
  LoadingState,
  PermissionBadge,
  StatusMessage,
} from '../components/UiFeedback.jsx';
import { formatFileSize, formatLocalDateTime } from '../utils/format.js';

export function MyDocuments() {
  const navigate = useNavigate();

  const [documents, setDocuments] = useState([]);
  const [loading, setLoading] = useState(true);
  const [pageStatus, setPageStatus] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;

    async function loadMine() {
      try {
        const data = await apiFetch('/api/documents/mine');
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

    loadMine();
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

  const totalShares = documents.reduce((sum, d) => sum + Number(d.share_count || 0), 0);
  const totalBytes = documents.reduce((sum, d) => sum + Number(d.size_bytes || 0), 0);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">My Documents</h1>
          <p className="page-subtitle">
            Private by default until you explicitly share with a colleague.
          </p>
        </div>
        <Link to="/upload" className="btn">
          Upload Document
        </Link>
      </div>

      {!loading && documents.length > 0 && (
        <div className="stats-strip">
          <div className="stat-card">
            <div className="stat-label">Vault Documents</div>
            <div className="stat-value">{documents.length}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Active Grants</div>
            <div className="stat-value">{totalShares}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Stored Volume</div>
            <div className="stat-value">{formatFileSize(totalBytes)}</div>
          </div>
        </div>
      )}

      <section className="card">
        <StatusMessage type="error" message={error} onDismiss={() => setError('')} />

        {loading ? (
          <LoadingState message="Loading your documents..." />
        ) : documents.length === 0 ? (
          <EmptyState
            title="No documents uploaded yet"
            description="Upload a document to store it securely and share it with others."
            action={
              <Link to="/upload" className="btn">
                Upload Document
              </Link>
            }
          />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Permission</th>
                  <th>Size</th>
                  <th>Created (Local)</th>
                  <th>Active Shares</th>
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
                    <td>
                      <PermissionBadge permission="owner" />
                    </td>
                    <td className="tabular">{formatFileSize(doc.size_bytes)}</td>
                    <td className="tabular">{formatLocalDateTime(doc.created_at)}</td>
                    <td className="tabular">{doc.share_count}</td>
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
