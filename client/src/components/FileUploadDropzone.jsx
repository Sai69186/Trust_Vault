/*
 * From Uiverse.io by alsaad1060 - https://uiverse.io/alsaad1060/polite-otter-85
 * MIT License, Copyright (c) alsaad1060
 */

import '../styles/fileUploadDropzone.css';

export function FileUploadDropzone({
  inputRef,
  id = 'upload-file',
  accept,
  describedBy,
  invalid = false,
  required = false,
  dragging = false,
  onDragOver,
  onDragLeave,
  onDrop,
  onChange,
}) {
  return (
    <div
      className="tv-file-upload-form"
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
    >
      <label
        className={`tv-file-upload-label ${dragging ? 'tv-file-upload-label--active' : ''}`}
        htmlFor={id}
      >
        <span className="sr-only">Document file: </span>
        <div className="tv-file-upload-design">
          <svg height="1em" viewBox="0 0 640 512" aria-hidden="true">
            <path d="M144 480C64.5 480 0 415.5 0 336c0-62.8 40.2-116.2 96.2-135.9c-.1-2.7-.2-5.4-.2-8.1c0-88.4 71.6-160 160-160c59.3 0 111 32.2 138.7 80.2C409.9 102 428.3 96 448 96c53 0 96 43 96 96c0 12.2-2.3 23.8-6.4 34.6C596 238.4 640 290.1 640 352c0 70.7-57.3 128-128 128H144zm79-217c-9.4 9.4-9.4 24.6 0 33.9s24.6 9.4 33.9 0l39-39V392c0 13.3 10.7 24 24 24s24-10.7 24-24V257.9l39 39c9.4 9.4 24.6 9.4 33.9 0s9.4-24.6 0-33.9l-80-80c-9.4-9.4-24.6-9.4-33.9 0l-80 80z" />
          </svg>
          <p>Drag and Drop</p>
          <p>or</p>
          <span className="tv-file-upload-browse">Browse file</span>
        </div>
        <input
          ref={inputRef}
          id={id}
          type="file"
          accept={accept}
          aria-describedby={describedBy}
          aria-invalid={invalid}
          onChange={onChange}
          required={required}
        />
      </label>
    </div>
  );
}
