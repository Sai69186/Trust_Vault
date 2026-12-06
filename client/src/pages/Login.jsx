/*
 * From Uiverse.io by vinodjangid07 - https://uiverse.io/vinodjangid07/horrible-warthog-14
 * MIT License, Copyright (c) vinodjangid07 (Vinod Jangid)
 */

import { useState } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth.js';
import { StatusMessage } from '../components/UiFeedback.jsx';
import '../styles/authForm.css';

export function Login() {
  const { user, login } = useAuth();
  const navigate = useNavigate();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  if (user) {
    return <Navigate to="/documents" replace />;
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');

    // Client-side required-field check (UX only; server validates with Zod).
    if (!username.trim() || !password) {
      setError('Username and password are required.');
      return;
    }

    if (mfaRequired && !/^\d{6}$/.test(totpCode.trim())) {
      setError('Enter the 6-digit authenticator code.');
      return;
    }

    setSubmitting(true);
    try {
      const result = await login({
        username: username.trim(),
        password,
        totpCode: mfaRequired ? totpCode.trim() : undefined,
      });
      if (result?.mfaRequired) {
        setMfaRequired(true);
        return;
      }
      navigate('/documents');
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="tv-auth-shell">
      <form className="tv-auth-form" onSubmit={handleSubmit} noValidate>
        <h1 className="tv-auth-heading">Login</h1>

        <div className="tv-auth-alert">
          <StatusMessage type="error" message={error} onDismiss={() => setError('')} />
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
            <path d="M13.106 7.222c0-2.967-2.249-5.032-5.482-5.032-3.35 0-5.646 2.318-5.646 5.702 0 3.493 2.235 5.708 5.762 5.708.862 0 1.689-.123 2.304-.335v-.862c-.43.199-1.354.328-2.29.328-2.926 0-4.813-1.88-4.813-4.798 0-2.844 1.921-4.881 4.594-4.881 2.735 0 4.608 1.688 4.608 4.156 0 1.682-.554 2.769-1.416 2.769-.492 0-.772-.28-.772-.76V5.206H8.923v.834h-.11c-.266-.595-.881-.964-1.6-.964-1.4 0-2.378 1.162-2.378 2.823 0 1.737.957 2.906 2.379 2.906.8 0 1.415-.39 1.709-1.087h.11c.081.67.703 1.148 1.503 1.148 1.572 0 2.57-1.415 2.57-3.643zm-7.177.704c0-1.197.54-1.907 1.456-1.907.93 0 1.524.738 1.524 1.907S8.308 9.84 7.371 9.84c-.895 0-1.442-.725-1.442-1.914z" />
          </svg>
          <label htmlFor="login-username" className="sr-only">
            Username
          </label>
          <input
            id="login-username"
            type="text"
            className="tv-auth-input"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            placeholder="Username"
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
            fill="#2e2e2e"
            viewBox="0 0 16 16"
            aria-hidden="true"
          >
            <path d="M8 1a2 2 0 0 1 2 2v4H6V3a2 2 0 0 1 2-2zm3 6V3a3 3 0 0 0-6 0v4a2 2 0 0 0-2 2v5a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2z" />
          </svg>
          <label htmlFor="login-password" className="sr-only">
            Password
          </label>
          <input
            id="login-password"
            type="password"
            className="tv-auth-input"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            placeholder="Password"
            aria-invalid={Boolean(error && !password)}
            required
          />
        </div>

        {mfaRequired && (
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
              <path d="M5.338 1.59a61.44 61.44 0 0 0-2.837.856.481.481 0 0 0-.328.39c-.554 4.157.726 7.19 2.253 9.188a10.725 10.725 0 0 0 2.287 2.233c.346.244.652.42.893.533.12.057.218.095.293.118a.55.55 0 0 0 .101.025.615.615 0 0 0 .1-.025c.076-.023.174-.061.294-.118.24-.113.547-.29.893-.533a10.726 10.726 0 0 0 2.287-2.233c1.527-1.997 2.807-5.031 2.253-9.188a.48.48 0 0 0-.328-.39c-.651-.213-1.75-.56-2.837-.855C9.552 1.29 8.531 1.067 8 1.067c-.53 0-1.552.223-2.662.524zM8 5c.535 0 .954.462.9.995l-.35 3.507a.552.552 0 0 1-1.1 0L7.1 5.995A.905.905 0 0 1 8 5zm.002 6a1 1 0 1 1 0 2 1 1 0 0 1 0-2z" />
            </svg>
            <label htmlFor="login-totp" className="sr-only">
              Authenticator Code
            </label>
            <input
              id="login-totp"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              className="tv-auth-input"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              placeholder="6-digit 2FA code"
              maxLength={6}
              required
            />
          </div>
        )}

        <button type="submit" className="tv-auth-submit" disabled={submitting}>
          {submitting ? 'Signing in...' : mfaRequired ? 'Verify & Sign in' : 'Sign in'}
        </button>

        <Link to="/forgot-password" className="tv-auth-link">
          Forgot password?
        </Link>

        <Link to="/signup" className="tv-auth-link">
          Need an account? Create one
        </Link>
      </form>
    </div>
  );
}
