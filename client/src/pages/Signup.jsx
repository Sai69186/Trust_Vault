/*
 * From Uiverse.io by vinodjangid07 - https://uiverse.io/vinodjangid07/horrible-warthog-14
 * MIT License, Copyright (c) vinodjangid07 (Vinod Jangid)
 */

import { useRef, useState } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth.js';
import { StatusMessage } from '../components/UiFeedback.jsx';
import '../styles/authForm.css';

const USERNAME_PATTERN = /^[a-zA-Z0-9_]+$/;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validateUsername(raw) {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'Username is required.';
  }
  if (trimmed.length < 3 || trimmed.length > 30) {
    return 'Username must be between 3 and 30 characters.';
  }
  if (!USERNAME_PATTERN.test(trimmed)) {
    return 'Username may only contain letters, numbers, and underscores.';
  }
  return '';
}

function validateEmail(raw) {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'Email address is required.';
  }
  if (trimmed.length > 255) {
    return 'Email address must be at most 255 characters.';
  }
  if (!EMAIL_PATTERN.test(trimmed)) {
    return 'Enter a valid email address.';
  }
  return '';
}

function validatePassword(raw) {
  if (!raw) {
    return 'Password is required.';
  }
  if (raw.length < 10) {
    return 'Password must be at least 10 characters.';
  }
  if (raw.length > 72) {
    return 'Password must be at most 72 characters.';
  }
  return '';
}

function validateConfirmPassword(confirmRaw, password) {
  if (!confirmRaw) {
    return 'Please confirm your password.';
  }
  if (confirmRaw !== password) {
    return 'Passwords do not match.';
  }
  return '';
}

function getPasswordStrength(password) {
  if (!password) {
    return { score: 0, label: 'Enter at least 10 characters' };
  }
  let score = 0;
  if (password.length >= 10) score += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
  if (/\d/.test(password)) score += 1;
  if (/[^a-zA-Z0-9]/.test(password) || password.length >= 14) score += 1;
  if (score === 0) score = 1;

  const labels = {
    1: 'Weak',
    2: 'Fair',
    3: 'Good',
    4: 'Strong',
  };
  return { score, label: labels[score] };
}

export function Signup() {
  const { user, signup } = useAuth();
  const navigate = useNavigate();

  const usernameRef = useRef(null);
  const emailRef = useRef(null);
  const passwordRef = useRef(null);
  const confirmRef = useRef(null);
  const inviteCodeRef = useRef(null);

  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('user');
  const [adminInviteCode, setAdminInviteCode] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [touched, setTouched] = useState({
    username: false,
    email: false,
    password: false,
    confirmPassword: false,
    adminInviteCode: false,
  });
  const [submitted, setSubmitted] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  if (user) {
    return <Navigate to={user.role === 'admin' ? '/admin/audit' : '/documents'} replace />;
  }

  const fieldErrors = {
    username: validateUsername(username),
    email: validateEmail(email),
    password: validatePassword(password),
    confirmPassword: validateConfirmPassword(confirmPassword, password),
    adminInviteCode:
      role === 'admin' && !adminInviteCode.trim() ? 'Administrator invite code is required.' : '',
  };

  const showError = {
    username: Boolean((touched.username || submitted) && fieldErrors.username),
    email: Boolean((touched.email || submitted) && fieldErrors.email),
    password: Boolean((touched.password || submitted) && fieldErrors.password),
    confirmPassword: Boolean((touched.confirmPassword || submitted) && fieldErrors.confirmPassword),
    adminInviteCode: Boolean((touched.adminInviteCode || submitted) && fieldErrors.adminInviteCode),
  };

  const strength = getPasswordStrength(password);
  const hasMinLength = password.length >= 10 && password.length <= 72;
  const hasLetter = /[a-zA-Z]/.test(password);
  const hasNumber = /\d/.test(password);

  function markTouched(field) {
    setTouched((prev) => ({ ...prev, [field]: true }));
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setSubmitted(true);
    setError('');

    if (
      fieldErrors.username ||
      fieldErrors.email ||
      fieldErrors.password ||
      fieldErrors.confirmPassword ||
      fieldErrors.adminInviteCode
    ) {
      if (fieldErrors.username) {
        usernameRef.current?.focus();
      } else if (fieldErrors.email) {
        emailRef.current?.focus();
      } else if (fieldErrors.password) {
        passwordRef.current?.focus();
      } else if (fieldErrors.confirmPassword) {
        confirmRef.current?.focus();
      } else if (fieldErrors.adminInviteCode) {
        inviteCodeRef.current?.focus();
      }
      return;
    }

    setSubmitting(true);
    try {
      const createdUser = await signup({
        username: username.trim(),
        email: email.trim(),
        password,
        role,
        adminInviteCode: role === 'admin' ? adminInviteCode.trim() : undefined,
      });
      navigate(createdUser?.role === 'admin' ? '/admin/audit' : '/documents');
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="tv-auth-shell">
      <form className="tv-auth-form tv-auth-form--admin" onSubmit={handleSubmit} noValidate>
        <h1 className="tv-auth-heading">Sign up</h1>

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
          <label htmlFor="signup-username" className="sr-only">
            Username
          </label>
          <input
            ref={usernameRef}
            id="signup-username"
            type="text"
            className={`tv-auth-input ${
              showError.username
                ? 'tv-auth-input--invalid'
                : touched.username && !fieldErrors.username
                  ? 'tv-auth-input--valid'
                  : ''
            }`}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            onBlur={() => markTouched('username')}
            autoComplete="username"
            placeholder="Username"
            aria-describedby="signup-username-feedback"
            aria-invalid={showError.username}
            required
          />
        </div>
        {showError.username ? (
          <span
            id="signup-username-feedback"
            role="alert"
            className="tv-field-feedback tv-field-feedback--error"
          >
            {fieldErrors.username}
          </span>
        ) : (
          <span id="signup-username-feedback" className="tv-auth-hint">
            3–30 chars: letters, numbers, or _
          </span>
        )}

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
          <label htmlFor="signup-email" className="sr-only">
            Email
          </label>
          <input
            ref={emailRef}
            id="signup-email"
            type="email"
            className={`tv-auth-input ${
              showError.email
                ? 'tv-auth-input--invalid'
                : touched.email && !fieldErrors.email
                  ? 'tv-auth-input--valid'
                  : ''
            }`}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            onBlur={() => markTouched('email')}
            autoComplete="email"
            placeholder="Email"
            aria-describedby="signup-email-feedback"
            aria-invalid={showError.email}
            required
          />
        </div>
        {showError.email && (
          <span
            id="signup-email-feedback"
            role="alert"
            className="tv-field-feedback tv-field-feedback--error"
          >
            {fieldErrors.email}
          </span>
        )}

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
          <label htmlFor="signup-password" className="sr-only">
            Password
          </label>
          <input
            ref={passwordRef}
            id="signup-password"
            type={showPassword ? 'text' : 'password'}
            className={`tv-auth-input tv-auth-input--with-toggle ${
              showError.password
                ? 'tv-auth-input--invalid'
                : touched.password && !fieldErrors.password
                  ? 'tv-auth-input--valid'
                  : ''
            }`}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onBlur={() => markTouched('password')}
            autoComplete="new-password"
            placeholder="Password"
            aria-describedby="signup-password-feedback"
            aria-invalid={showError.password}
            required
          />
          <button
            type="button"
            className="filter-pill tv-pwd-toggle"
            onClick={() => setShowPassword((prev) => !prev)}
            aria-label={showPassword ? 'Hide password' : 'Show password'}
          >
            {showPassword ? 'Hide' : 'Show'}
          </button>
        </div>

        <div className="tv-pwd-strength" aria-live="polite">
          <div className="tv-pwd-bars" aria-hidden="true">
            {[1, 2, 3, 4].map((level) => (
              <span
                key={level}
                className={`tv-pwd-bar ${strength.score >= level ? `tv-pwd-bar--${strength.score}` : ''}`}
              />
            ))}
          </div>
          <div className="tv-pwd-meta">
            <span>Strength: {strength.label}</span>
            <span>{password.length}/72</span>
          </div>
        </div>

        <ul className="tv-pwd-checks" aria-label="Password requirements">
          <li className={`tv-pwd-check ${hasMinLength ? 'tv-pwd-check--met' : ''}`}>
            {hasMinLength ? '✓' : '○'} 10–72 chars
          </li>
          <li className={`tv-pwd-check ${hasLetter ? 'tv-pwd-check--met' : ''}`}>
            {hasLetter ? '✓' : '○'} Letter
          </li>
          <li className={`tv-pwd-check ${hasNumber ? 'tv-pwd-check--met' : ''}`}>
            {hasNumber ? '✓' : '○'} Number
          </li>
        </ul>

        {showError.password && (
          <span
            id="signup-password-feedback"
            role="alert"
            className="tv-field-feedback tv-field-feedback--error"
          >
            {fieldErrors.password}
          </span>
        )}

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
          <label htmlFor="signup-confirm-password" className="sr-only">
            Confirm password
          </label>
          <input
            ref={confirmRef}
            id="signup-confirm-password"
            type={showPassword ? 'text' : 'password'}
            className={`tv-auth-input ${
              showError.confirmPassword
                ? 'tv-auth-input--invalid'
                : touched.confirmPassword && !fieldErrors.confirmPassword
                  ? 'tv-auth-input--valid'
                  : ''
            }`}
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            onBlur={() => markTouched('confirmPassword')}
            autoComplete="new-password"
            placeholder="Confirm password"
            aria-describedby="signup-confirm-feedback"
            aria-invalid={showError.confirmPassword}
            required
          />
        </div>
        {showError.confirmPassword && (
          <span
            id="signup-confirm-feedback"
            role="alert"
            className="tv-field-feedback tv-field-feedback--error"
          >
            {fieldErrors.confirmPassword}
          </span>
        )}

        <div className="tv-auth-role-row">
          <label htmlFor="signup-role" className="tv-auth-role-label">
            Account Role
          </label>
          <select
            id="signup-role"
            className="tv-auth-select"
            value={role}
            onChange={(e) => {
              const nextRole = e.target.value;
              setRole(nextRole);
              if (nextRole !== 'admin') {
                setAdminInviteCode('');
              }
            }}
          >
            <option value="user">User — Manage &amp; share own documents</option>
            <option value="admin">Admin — Audit logs &amp; revoke unsafe shares</option>
          </select>
        </div>
        <span className="tv-auth-hint" style={{ marginTop: '2px' }}>
          {role === 'admin'
            ? 'Selected: Admin — requires ADMIN_INVITE_CODE and opens /admin/audit.'
            : 'Selected: User — signs into My Documents (/documents).'}
        </span>

        {role === 'admin' && (
          <>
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
                <path d="M0 8a4 4 0 0 1 7.465-2H14a.5.5 0 0 1 .354.146l1.5 1.5a.5.5 0 0 1 0 .708l-1.5 1.5a.5.5 0 0 1-.708 0L13 9.207l-.646.647a.5.5 0 0 1-.708 0L11 9.207l-.646.647a.5.5 0 0 1-.708 0L9 9.207l-.646.647A.5.5 0 0 1 8 10h-.535A4 4 0 0 1 0 8zm4-3a3 3 0 1 0 2.712 4.285A.5.5 0 0 1 7.163 9h.63l.853-.854a.5.5 0 0 1 .708 0l.646.647.646-.647a.5.5 0 0 1 .708 0l.646.647.646-.647a.5.5 0 0 1 .708 0l.646.647.793-.793-1-1h-6.63a.5.5 0 0 1-.451-.285A3 3 0 0 0 4 5z" />
                <path d="M4 8a1 1 0 1 1-2 0 1 1 0 0 1 2 0z" />
              </svg>
              <label htmlFor="signup-admin-invite-code" className="sr-only">
                Admin Invite Code
              </label>
              <input
                ref={inviteCodeRef}
                id="signup-admin-invite-code"
                type="password"
                className={`tv-auth-input ${
                  showError.adminInviteCode
                    ? 'tv-auth-input--invalid'
                    : touched.adminInviteCode && !fieldErrors.adminInviteCode
                      ? 'tv-auth-input--valid'
                      : ''
                }`}
                value={adminInviteCode}
                onChange={(e) => setAdminInviteCode(e.target.value)}
                onBlur={() => markTouched('adminInviteCode')}
                autoComplete="off"
                placeholder="Admin Invite Code"
                aria-describedby="signup-invite-feedback"
                aria-invalid={showError.adminInviteCode}
                required
              />
            </div>
            {showError.adminInviteCode ? (
              <span
                id="signup-invite-feedback"
                role="alert"
                className="tv-field-feedback tv-field-feedback--error"
              >
                {fieldErrors.adminInviteCode}
              </span>
            ) : (
              <span id="signup-invite-feedback" className="tv-auth-hint">
                Configured on the server via ADMIN_INVITE_CODE.
              </span>
            )}
          </>
        )}

        <button type="submit" className="tv-auth-submit" disabled={submitting}>
          {submitting ? 'Creating account...' : 'Create account'}
        </button>

        <Link to="/login" className="tv-auth-link">
          Already have an account? Sign in
        </Link>
      </form>
    </div>
  );
}
