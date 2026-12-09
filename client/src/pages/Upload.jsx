import { useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { apiUpload } from '../api.js';
import { FileUploadDropzone } from '../components/FileUploadDropzone.jsx';
import { StatusMessage } from '../components/UiFeedback.jsx';
import { UploadButtonContent } from '../components/UploadButton.jsx';
import { WaveInput } from '../components/WaveInput.jsx';
import { formatFileSize, getFileBadgeInfo } from '../utils/format.js';

const ALLOWED_EXTENSIONS = ['.pdf', '.png', '.jpg', '.jpeg', '.txt', '.docx'];
const MAX_CLIENT_BYTES = 10 * 1024 * 1024;

export function Upload() {
  const navigate = useNavigate();
  const fileInputRef = useRef(null);

  const [title, setTitle] = useState('');
  const [file, setFile] = useState(null);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  function selectFile(selected) {
    setFile(selected || null);
    setError('');
  }

  function handleFileChange(e) {
    selectFile(e.target.files?.[0]);
  }

  function handleDrop(e) {
    e.preventDefault();
    setDragging(false);
    const dropped = e.dataTransfer?.files?.[0];
    if (dropped) {
      selectFile(dropped);
    }
  }

  function clearSelectedFile() {
    setFile(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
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
      <header className="workbench-header">
        <div>
          <h1 className="workbench-header-title">Upload Document</h1>
        </div>
        <div className="workbench-header-right">
          <Link to="/documents" className="btn btn-secondary">
            Back to My documents
          </Link>
        </div>
      </header>

      <div className="upload-single-wrap">
        <section className="card">
          <StatusMessage type="error" message={error} onDismiss={() => setError('')} />

          <form onSubmit={handleSubmit} noValidate>
            <div className="form-group">
              <WaveInput
                id="upload-title"
                label="Title (optional)"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                maxLength={200}
                aria-describedby="upload-title-hint"
              />
              <span id="upload-title-hint" className="field-hint">
                Defaults to filename if left blank.
              </span>
            </div>

            <div className="form-group">
              <div className="file-dropzone-head">
                <div>
                  <span className="file-dropzone-title">Document file</span>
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

              <FileUploadDropzone
                inputRef={fileInputRef}
                id="upload-file"
                accept=".pdf,.png,.jpg,.jpeg,.txt,.docx"
                describedBy="upload-file-hint"
                invalid={Boolean(error && !file)}
                required
                dragging={dragging}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={handleDrop}
                onChange={handleFileChange}
              />

              <span id="upload-file-hint" className="field-hint">
                Private by default until you share it.
              </span>

              {file && (
                <div className="file-selected-card">
                  <div className="file-selected-meta">
                    <span
                      className={`file-type-chip file-type-chip--${getFileBadgeInfo(file.type, file.name).tone}`}
                    >
                      {getFileBadgeInfo(file.type, file.name).label}
                    </span>
                    <span>
                      {file.name} ({formatFileSize(file.size)})
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn-secondary btn-sm"
                    aria-label="Clear selected file"
                    onClick={clearSelectedFile}
                  >
                    Remove
                  </button>
                </div>
              )}
            </div>

            <div className="actions-bar">
              <button type="submit" className="tv-upload-btn" disabled={submitting}>
                <UploadButtonContent label={submitting ? 'Uploading...' : 'Upload'} />
              </button>
            </div>
          </form>
        </section>
      </div>
    </>
  );
}
