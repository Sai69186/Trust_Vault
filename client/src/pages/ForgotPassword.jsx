/*
 * From Uiverse.io by vinodjangid07 - https://uiverse.io/vinodjangid07/horrible-warthog-14
 * MIT License, Copyright (c) vinodjangid07 (Vinod Jangid)
 */

import { useState } from 'react';
import { Link } from 'react-router-dom';
import { apiFetch } from '../api.js';
import { StatusMessage } from '../components/UiFeedback.jsx';
import '../styles/authForm.css';

export function ForgotPassword() {
  const [email, setEmail] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setMessage('');

    if (!email.trim()) {
      setError('Email is required.');
      return;
    }

    setSubmitting(true);
    try {
      const data = await apiFetch('/api/auth/forgot-password', {
        method: 'POST',
        body: { email: email.trim() },
      });
      setMessage(
        data?.message ||
          'If an account with that email exists, password reset instructions have been sent.'
      );
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="tv-auth-shell">
      <form className="tv-auth-form" onSubmit={handleSubmit} noValidate>
        <h1 className="tv-auth-heading">Reset</h1>

        <div className="tv-auth-alert">
          <StatusMessage type="error" message={error} onDismiss={() => setError('')} />
          <StatusMessage type="success" message={message} onDismiss={() => setMessage('')} />
        </div>

        <div className="tv-auth-input-wrap">
          <svg
            className="tv-auth-input-icon"
            xmlns="http://www.w3.org/2000/svg"
            width="16"
            height="16"
            fill="#2e2e2e"
            viewBox="0 0 16 16"
            aria-hidden="true"
          >
            <path d="M0 4a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H2a2 2 0 0 1-2-2V4zm2-1a1 1 0 0 0-1 1v.217l7 4.2 7-4.2V4a1 1 0 0 0-1-1H2zm13 2.383-4.758 2.855L15 11.114v-5.73zm-.034 6.878L9.271 8.82 8 9.583 6.728 8.82l-5.694 3.44A1 1 0 0 0 2 13h12a1 1 0 0 0 .966-.739zM1 11.114l4.758-2.876L1 5.383v5.73z" />
          </svg>
          <label htmlFor="forgot-email" className="sr-only">
            Email
          </label>
          <input
            id="forgot-email"
            type="email"
            className="tv-auth-input"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoComplete="email"
            placeholder="Account Email"
            required
          />
        </div>

        <span className="tv-auth-hint">
          Sends a single-use reset link when SMTP is configured (or ask an admin to run{' '}
          <code>npm run create-reset-link</code>).
        </span>

        <button type="submit" className="tv-auth-submit" disabled={submitting}>
          {submitting ? 'Sending...' : 'Request Reset'}
        </button>

        <Link to="/login" className="tv-auth-link">
          Back to Sign in
        </Link>
      </form>
    </div>
  );
}
