import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { apiUpload } from '../api.js';
import { FileDocIcon, UploadCloudIcon } from '../components/Icons.jsx';
import { StatusMessage } from '../components/UiFeedback.jsx';
import { formatFileSize } from '../utils/format.js';

const ALLOWED_EXTENSIONS = ['.pdf', '.png', '.jpg', '.jpeg', '.txt', '.docx'];
const MAX_CLIENT_BYTES = 10 * 1024 * 1024;

export function Upload() {
  const navigate = useNavigate();

  const [title, setTitle] = useState('');
  const [file, setFile] = useState(null);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  function handleFileChange(e) {
    const selected = e.target.files?.[0] || null;
    setFile(selected);
    setError('');
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');

    // UX checks only; the server enforces file size, extension, and magic bytes.
    if (!file) {
      setError('Please select a file to upload.');
      return;
    }

    const lowerName = file.name.toLowerCase();
    const hasAllowedExt = ALLOWED_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
    if (!hasAllowedExt) {
      setError('Allowed file types: .pdf, .png, .jpg, .jpeg, .txt, .docx.');
      return;
    }

    if (file.size === 0) {
      setError('File cannot be empty.');
      return;
    }

    if (file.size > MAX_CLIENT_BYTES) {
      setError('File exceeds 10 MB.');
      return;
    }

    const formData = new FormData();
    if (title.trim()) {
      formData.append('title', title.trim());
    }
    formData.append('file', file);

    setSubmitting(true);
    try {
      const data = await apiUpload('/api/documents', formData);
      navigate(`/documents/${data.document.id}`);
    } catch (err) {
      if (err.status === 401) {
        navigate('/login', { replace: true });
        return;
      }
      if (err.status === 403) {
        setError("You don't have permission");
      } else if (err.status === 404) {
        setError('Not found');
      } else {
        setError(err.message);
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Upload Document</h1>
          <p className="page-subtitle">
            Validated server-side by extension and magic bytes; private to you until shared.
          </p>
        </div>
        <Link to="/documents" className="btn btn-secondary">
          Back to My documents
        </Link>
      </div>

      <section className="card">
        <StatusMessage type="error" message={error} onDismiss={() => setError('')} />

        <form onSubmit={handleSubmit} noValidate>
          <div className="form-group">
            <label htmlFor="upload-title">Title (optional)</label>
            <input
              id="upload-title"
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              maxLength={200}
              aria-describedby="upload-title-hint"
              placeholder="e.g. Q4 Security Report"
            />
            <span id="upload-title-hint" className="field-hint">
              Defaults to the uploaded filename if left blank.
            </span>
          </div>

          <div className="form-group">
            <div className="file-dropzone">
              <div className="file-dropzone-head">
                <UploadCloudIcon size={24} />
                <div>
                  <label htmlFor="upload-file">Document file</label>
                  <div className="format-pills" aria-hidden="true">
                    {ALLOWED_EXTENSIONS.map((ext) => (
                      <span key={ext} className="format-pill">
                        {ext}
                      </span>
                    ))}
                    <span className="format-pill">Max 10 MB</span>
                  </div>
                </div>
              </div>

              <input
                id="upload-file"
                type="file"
                accept=".pdf,.png,.jpg,.jpeg,.txt,.docx"
                aria-describedby="upload-file-hint"
                aria-invalid={Boolean(error && !file)}
                onChange={handleFileChange}
                required
              />
              <span id="upload-file-hint" className="field-hint">
                Stored in PostgreSQL BYTEA with SHA-256 checksum; never served from disk.
              </span>

              {file && (
                <div className="file-selected-pill">
                  <FileDocIcon size={15} />
                  <span>
                    {file.name} ({formatFileSize(file.size)})
                  </span>
                </div>
              )}
            </div>
          </div>

          <div className="actions-bar">
            <button type="submit" disabled={submitting}>
              {submitting ? 'Uploading...' : 'Upload'}
            </button>
          </div>
        </form>
      </section>
    </>
  );
}
