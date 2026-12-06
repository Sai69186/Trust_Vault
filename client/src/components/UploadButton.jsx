/*
 * From Uiverse.io by Creatlydev - https://uiverse.io/Creatlydev/dangerous-donkey-67
 * MIT License, Copyright (c) Creatlydev (Samir Yangua Ruiz)
 */

import '../styles/uploadButton.css';

export function UploadButtonContent({ label = 'Upload' }) {
  return (
    <>
      <span className="tv-upload-btn__icon" aria-hidden="true">
        <svg
          strokeLinejoin="round"
          strokeLinecap="round"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.5"
          viewBox="0 0 24 24"
          height="24"
          width="24"
          xmlns="http://www.w3.org/2000/svg"
        >
          <path fill="none" d="M0 0h24v24H0z" stroke="none" />
          <path d="M7 18a4.6 4.4 0 0 1 0 -9a5 4.5 0 0 1 11 2h1a3.5 3.5 0 0 1 0 7h-1" />
          <path d="M9 15l3 -3l3 3" />
          <path d="M12 12l0 9" />
        </svg>
      </span>
      <span className="tv-upload-btn__text">{label}</span>
    </>
  );
}
