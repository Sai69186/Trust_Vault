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

function validateAdminInviteCode(accountType, rawCode) {
  if (accountType !== 'admin') {
    return '';
  }
  if (!rawCode.trim()) {
    return 'Admin invite code is required.';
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

  const [accountType, setAccountType] = useState('user');
  const [adminInviteCode, setAdminInviteCode] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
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
    adminInviteCode: validateAdminInviteCode(accountType, adminInviteCode),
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
      const signedInUser = await signup({
        username: username.trim(),
        email: email.trim(),
        password,
        accountType,
        adminInviteCode: accountType === 'admin' ? adminInviteCode.trim() : undefined,
      });
      navigate(signedInUser?.role === 'admin' ? '/admin/audit' : '/documents');
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="tv-auth-shell">
      <form className="tv-auth-form" onSubmit={handleSubmit} noValidate>
        <h1 className="tv-auth-heading">Sign up</h1>

        <div className="tv-auth-alert">
          <StatusMessage type="error" message={error} onDismiss={() => setError('')} />
        </div>

        <div className="tv-auth-role-row">
          <label htmlFor="signup-account-type" className="tv-auth-role-label">
            Account role
          </label>
          <select
            id="signup-account-type"
            className="tv-auth-role-select"
            value={accountType}
            onChange={(e) => {
              setAccountType(e.target.value);
              setError('');
            }}
          >
            <option value="user">User</option>
            <option value="admin">Admin</option>
          </select>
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

        {accountType === 'admin' && (
          <>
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
                <path d="M5.338 1.59a61.44 61.44 0 0 0-2.837.856.481.481 0 0 0-.328.39c-.554 4.157.726 7.19 2.253 9.188a10.725 10.725 0 0 0 2.287 2.233c.346.244.652.42.893.533.12.057.218.095.293.118a.55.55 0 0 0 .101.025.615.615 0 0 0 .1-.025c.076-.023.174-.061.294-.118.24-.113.547-.29.893-.533a10.726 10.726 0 0 0 2.287-2.233c1.527-1.997 2.807-5.031 2.253-9.188a.48.48 0 0 0-.328-.39c-.651-.213-1.75-.56-2.837-.855C9.552 1.29 8.531 1.067 8 1.067c-.53 0-1.552.223-2.662.524zM5.072.56C6.157.265 7.31 0 8 0s1.843.265 2.928.56c1.11.3 2.229.655 2.887.87a1.54 1.54 0 0 1 1.044 1.262c.596 4.477-.787 7.795-2.465 9.99a11.775 11.775 0 0 1-2.517 2.453 7.159 7.159 0 0 1-1.048.625c-.28.132-.581.24-.829.24s-.548-.108-.829-.24a7.158 7.158 0 0 1-1.048-.625 11.777 11.777 0 0 1-2.517-2.453C1.928 10.487.545 7.169 1.141 2.692A1.54 1.54 0 0 1 2.185 1.43 62.456 62.456 0 0 1 5.072.56z" />
              </svg>
              <label htmlFor="signup-admin-code" className="sr-only">
                Admin invite code
              </label>
              <input
                ref={inviteCodeRef}
                id="signup-admin-code"
                type={showPassword ? 'text' : 'password'}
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
                placeholder="Admin invite code"
                aria-describedby="signup-admin-code-feedback"
                aria-invalid={showError.adminInviteCode}
                required
              />
            </div>
            {showError.adminInviteCode ? (
              <span
                id="signup-admin-code-feedback"
                role="alert"
                className="tv-field-feedback tv-field-feedback--error"
              >
                {fieldErrors.adminInviteCode}
              </span>
            ) : (
              <span id="signup-admin-code-feedback" className="tv-auth-hint">
                Required to register an administrator account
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
