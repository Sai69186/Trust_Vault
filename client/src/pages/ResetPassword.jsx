/*
 * From Uiverse.io by vinodjangid07 - https://uiverse.io/vinodjangid07/horrible-warthog-14
 * MIT License, Copyright (c) vinodjangid07 (Vinod Jangid)
 */

import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { apiFetch } from '../api.js';
import { StatusMessage } from '../components/UiFeedback.jsx';
import '../styles/authForm.css';

export function ResetPassword() {
  const [searchParams] = useSearchParams();
  const [token, setToken] = useState(() => searchParams.get('token') || '');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setMessage('');

    if (!token.trim()) {
      setError('Reset token is required.');
      return;
    }
    if (newPassword.length < 10) {
      setError('Password must be at least 10 characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const data = await apiFetch('/api/auth/reset-password', {
        method: 'POST',
        body: { token: token.trim(), newPassword },
      });
      setMessage(data?.message || 'Password updated. Please sign in.');
      setNewPassword('');
      setConfirmPassword('');
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="tv-auth-shell">
      <form className="tv-auth-form" onSubmit={handleSubmit} noValidate>
        <h1 className="tv-auth-heading">New Password</h1>

        <div className="tv-auth-alert">
          <StatusMessage type="error" message={error} onDismiss={() => setError('')} />
          <StatusMessage type="success" message={message} onDismiss={() => setMessage('')} />
        </div>

        <div className="tv-auth-input-wrap">
          <label htmlFor="reset-token" className="sr-only">
            Reset Token
          </label>
          <input
            id="reset-token"
            type="text"
            className="tv-auth-input"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="Reset Token"
            required
          />
        </div>

        <div className="tv-auth-input-wrap">
          <label htmlFor="reset-password" className="sr-only">
            New Password
          </label>
          <input
            id="reset-password"
            type="password"
            className="tv-auth-input"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            autoComplete="new-password"
            placeholder="New Password (min 10 chars)"
            required
          />
        </div>

        <div className="tv-auth-input-wrap">
          <label htmlFor="reset-confirm" className="sr-only">
            Confirm Password
          </label>
          <input
            id="reset-confirm"
            type="password"
            className="tv-auth-input"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            autoComplete="new-password"
            placeholder="Confirm Password"
            required
          />
        </div>

        <button type="submit" className="tv-auth-submit" disabled={submitting}>
          {submitting ? 'Updating...' : 'Update Password'}
        </button>

        <Link to="/login" className="tv-auth-link">
          Back to Sign in
        </Link>
      </form>
    </div>
  );
}
