import { useState } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth.js';
import { AuditCheckIcon, ShieldLockIcon } from '../components/Icons.jsx';
import { StatusMessage } from '../components/UiFeedback.jsx';

export function Signup() {
  const { user, signup } = useAuth();
  const navigate = useNavigate();

  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  if (user) {
    return <Navigate to="/documents" replace />;
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');

    // Client-side required-field check (UX only; server enforces full Zod schema and role='user').
    if (!username.trim() || !email.trim() || !password) {
      setError('Username, email, and password are required.');
      return;
    }

    setSubmitting(true);
    try {
      await signup({
        username: username.trim(),
        email: email.trim(),
        password,
      });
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
          <h1>Sign up</h1>
          <p className="page-subtitle">Create a TrustVault account to store and share files.</p>
        </div>

        <StatusMessage type="error" message={error} onDismiss={() => setError('')} />

        <form onSubmit={handleSubmit} noValidate>
          <div className="form-group">
            <label htmlFor="signup-username">Username</label>
            <input
              id="signup-username"
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              placeholder="e.g. alice_sec"
              aria-describedby="signup-username-hint"
              aria-invalid={Boolean(error && !username.trim())}
              required
            />
            <span id="signup-username-hint" className="field-hint">
              3–30 characters: letters, numbers, or underscores.
            </span>
          </div>

          <div className="form-group">
            <label htmlFor="signup-email">Email</label>
            <input
              id="signup-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="email"
              placeholder="alice@company.com"
              aria-invalid={Boolean(error && !email.trim())}
              required
            />
          </div>

          <div className="form-group">
            <label htmlFor="signup-password">Password</label>
            <input
              id="signup-password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="new-password"
              placeholder="Minimum 10 characters"
              aria-describedby="signup-password-hint"
              aria-invalid={Boolean(error && !password)}
              required
            />
            <span id="signup-password-hint" className="field-hint">
              Minimum 10 characters, hashed server-side with bcrypt.
            </span>
          </div>

          <button type="submit" className="btn-full" disabled={submitting}>
            {submitting ? 'Creating account...' : 'Create account'}
          </button>
        </form>

        <p className="muted auth-footer">
          Already have an account? <Link to="/login">Sign in</Link>
        </p>

        <div className="auth-trust-strip">
          <span className="auth-trust-item">
            <AuditCheckIcon size={13} /> Private by default
          </span>
          <span className="auth-trust-item">
            <AuditCheckIcon size={13} /> HttpOnly Strict cookies
          </span>
        </div>
      </section>
    </div>
  );
}
