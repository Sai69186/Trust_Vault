import { useState } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth.js';
import { AuditCheckIcon, ShieldLockIcon } from '../components/Icons.jsx';
import { StatusMessage } from '../components/UiFeedback.jsx';

export function Login() {
  const { user, login } = useAuth();
  const navigate = useNavigate();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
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

    setSubmitting(true);
    try {
      await login({ username: username.trim(), password });
      navigate('/documents');
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="auth-container">
      <section className="card auth-card">
        <div className="auth-header">
          <div className="auth-icon">
            <ShieldLockIcon size={22} />
          </div>
          <h1>Login</h1>
          <p className="page-subtitle">Sign in to access your encrypted document vault.</p>
        </div>

        <StatusMessage type="error" message={error} onDismiss={() => setError('')} />

        <form onSubmit={handleSubmit} noValidate>
          <div className="form-group">
            <label htmlFor="login-username">Username</label>
            <input
              id="login-username"
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              placeholder="Enter your username"
              aria-invalid={Boolean(error && !username.trim())}
              required
            />
          </div>

          <div className="form-group">
            <label htmlFor="login-password">Password</label>
            <input
              id="login-password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              placeholder="Enter your password"
              aria-invalid={Boolean(error && !password)}
              required
            />
          </div>

          <button type="submit" className="btn-full" disabled={submitting}>
            {submitting ? 'Signing in...' : 'Sign in'}
          </button>
        </form>

        <p className="muted auth-footer">
          Need an account? <Link to="/signup">Create one</Link>
        </p>

        <div className="auth-trust-strip">
          <span className="auth-trust-item">
            <AuditCheckIcon size={13} /> Server-enforced RBAC
          </span>
          <span className="auth-trust-item">
            <AuditCheckIcon size={13} /> Immediate revocation
          </span>
          <span className="auth-trust-item">
            <AuditCheckIcon size={13} /> SHA-256 audit chain
          </span>
        </div>
      </section>
    </div>
  );
}
