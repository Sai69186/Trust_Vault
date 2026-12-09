/*
 * From Uiverse.io by vinodjangid07 - https://uiverse.io/vinodjangid07/horrible-warthog-14
 * MIT License, Copyright (c) vinodjangid07 (Vinod Jangid)
 */

import { useState } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth.js';
import { AuditCheckIcon } from '../components/Icons.jsx';
import { StatusMessage } from '../components/UiFeedback.jsx';
import '../styles/authForm.css';

export function AdminLogin() {
  const { user, login, logout } = useAuth();
  const navigate = useNavigate();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  if (user) {
    return <Navigate to={user.role === 'admin' ? '/admin/audit' : '/documents'} replace />;
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');

    if (!username.trim() || !password) {
      setError('Administrator username and password are required.');
      return;
    }

    setSubmitting(true);
    try {
      const signedInUser = await login({ username: username.trim(), password });
      if (signedInUser?.role !== 'admin') {
        await logout();
        setError('Administrator credentials are required for the Admin Portal.');
        return;
      }
      navigate('/admin/audit');
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="tv-auth-shell">
      <form className="tv-auth-form tv-auth-form--admin" onSubmit={handleSubmit} noValidate>
        <div className="tv-admin-badge">
          <AuditCheckIcon size={14} />
          <span>ADMIN PORTAL · AUDIT OVERSIGHT</span>
        </div>
        <h1 className="tv-auth-heading">Admin Login</h1>

        <div className="tv-auth-alert">
          <StatusMessage type="error" message={error} onDismiss={() => setError('')} />
        </div>

        <div className="tv-auth-input-wrap">
          <svg
            className="tv-auth-input-icon"
            xmlns="http://www.w3.org/2000/svg"
            width="16"
            height="16"
            fill="#d6c3a5"
            viewBox="0 0 16 16"
            aria-hidden="true"
          >
            <path d="M13.106 7.222c0-2.967-2.249-5.032-5.482-5.032-3.35 0-5.646 2.318-5.646 5.702 0 3.493 2.235 5.708 5.762 5.708.862 0 1.689-.123 2.304-.335v-.862c-.43.199-1.354.328-2.29.328-2.926 0-4.813-1.88-4.813-4.798 0-2.844 1.921-4.881 4.594-4.881 2.735 0 4.608 1.688 4.608 4.156 0 1.682-.554 2.769-1.416 2.769-.492 0-.772-.28-.772-.76V5.206H8.923v.834h-.11c-.266-.595-.881-.964-1.6-.964-1.4 0-2.378 1.162-2.378 2.823 0 1.737.957 2.906 2.379 2.906.8 0 1.415-.39 1.709-1.087h.11c.081.67.703 1.148 1.503 1.148 1.572 0 2.57-1.415 2.57-3.643zm-7.177.704c0-1.197.54-1.907 1.456-1.907.93 0 1.524.738 1.524 1.907S8.308 9.84 7.371 9.84c-.895 0-1.442-.725-1.442-1.914z" />
          </svg>
          <label htmlFor="admin-username" className="sr-only">
            Admin Username
          </label>
          <input
            id="admin-username"
            type="text"
            className="tv-auth-input"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            placeholder="Admin Username"
            aria-invalid={Boolean(error && !username.trim())}
            required
          />
        </div>

        <div className="tv-auth-input-wrap">
          <svg
            className="tv-auth-input-icon"
            xmlns="http://www.w3.org/2000/svg"
            width="16"
            height="16"
            fill="#d6c3a5"
            viewBox="0 0 16 16"
            aria-hidden="true"
          >
            <path d="M8 1a2 2 0 0 1 2 2v4H6V3a2 2 0 0 1 2-2zm3 6V3a3 3 0 0 0-6 0v4a2 2 0 0 0-2 2v5a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2z" />
          </svg>
          <label htmlFor="admin-password" className="sr-only">
            Admin Password
          </label>
          <input
            id="admin-password"
            type={showPassword ? 'text' : 'password'}
            className="tv-auth-input tv-auth-input--with-toggle"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            placeholder="Admin Password"
            aria-invalid={Boolean(error && !password)}
            required
          />
          <button
            type="button"
            className="filter-pill tv-pwd-toggle"
            onClick={() => setShowPassword((prev) => !prev)}
            aria-label={showPassword ? 'Hide admin password' : 'Show admin password'}
          >
            {showPassword ? 'Hide' : 'Show'}
          </button>
        </div>

        <button type="submit" className="tv-auth-submit" disabled={submitting}>
          {submitting ? 'Verifying Admin...' : 'Sign in as Admin'}
        </button>

        <Link to="/login" className="tv-auth-link">
          Member login? Sign in here
        </Link>
      </form>
    </div>
  );
}
