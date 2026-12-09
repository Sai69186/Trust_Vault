/*
 * From Uiverse.io by vinodjangid07 - https://uiverse.io/vinodjangid07/thin-duck-22
 * MIT License, Copyright (c) vinodjangid07 (Vinod Jangid)
 */

import { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth.js';
import { AuditCheckIcon, EyeIcon, FileDocIcon, ShieldLockIcon, UploadCloudIcon } from './Icons.jsx';
import { NavMenu } from './NavMenu.jsx';
import '../styles/logoutButton.css';

function UserPlusIcon() {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2" />
      <circle cx="8.5" cy="7" r="4" />
      <line x1="20" y1="8" x2="20" y2="14" />
      <line x1="23" y1="11" x2="17" y2="11" />
    </svg>
  );
}

export function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [loggingOut, setLoggingOut] = useState(false);

  const isAdmin = user?.role === 'admin';

  async function handleLogout() {
    if (loggingOut) {
      return;
    }
    const target = isAdmin ? '/admin/login' : '/login';
    setLoggingOut(true);
    try {
      await logout();
    } catch (err) {
      console.error('Logout failed:', err.message);
    } finally {
      setLoggingOut(false);
      navigate(target, { replace: true });
    }
  }

  const mainNavItems = user
    ? isAdmin
      ? [
          { to: '/admin/audit', label: 'Admin Audit', icon: <AuditCheckIcon size={16} /> },
          { to: '/admin/documents', label: 'All Documents', icon: <FileDocIcon size={16} /> },
        ]
      : [
          { to: '/documents', label: 'My documents', icon: <FileDocIcon size={16} /> },
          { to: '/shared', label: 'Shared with me', icon: <EyeIcon size={16} /> },
          { to: '/upload', label: 'Upload', icon: <UploadCloudIcon size={16} /> },
        ]
    : [];

  const authNavItems = [
    { to: '/login', label: 'Login', icon: <ShieldLockIcon size={16} /> },
    { to: '/signup', label: 'Signup', icon: <UserPlusIcon /> },
    { to: '/admin/login', label: 'Admin Login', icon: <AuditCheckIcon size={16} /> },
  ];

  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <header className="navbar">
        <div className="navbar-accent-bar" aria-hidden="true" />
        <div className="navbar-inner">
          <div className="navbar-left">
            <NavLink to={isAdmin ? '/admin/audit' : '/documents'} className="navbar-brand">
              <span className="brand-mark">
                <ShieldLockIcon size={18} />
              </span>
              <span className="brand-copy">
                <span className="brand-title">TrustVault</span>
              </span>
            </NavLink>
          </div>

          {user && <NavMenu items={mainNavItems} ariaLabel="Main navigation" />}

          {user ? (
            <div className="navbar-user">
              <div className="user-pill">
                <span className="user-avatar" aria-hidden="true">
                  {user.username.slice(0, 1)}
                </span>
                <span className="user-identity">
                  <span className="user-name">{user.username}</span>
                </span>
                <span className={`badge ${user.role === 'admin' ? 'badge-admin' : ''}`}>
                  {user.role}
                </span>
              </div>

              <span className="navbar-divider" aria-hidden="true" />

              <button
                type="button"
                className="tv-logout-btn"
                onClick={handleLogout}
                disabled={loggingOut}
                aria-busy={loggingOut}
                aria-label={loggingOut ? 'Logging out' : 'Logout'}
              >
                <span className="tv-logout-sign" aria-hidden="true">
                  <svg viewBox="0 0 512 512">
                    <path d="M377.9 105.9L500.7 228.7c7.2 7.2 11.3 17.1 11.3 27.3s-4.1 20.1-11.3 27.3L377.9 406.1c-6.4 6.4-15 9.9-24 9.9c-18.7 0-33.9-15.2-33.9-33.9l0-62.1-128 0c-17.7 0-32-14.3-32-32l0-64c0-17.7 14.3-32 32-32l128 0 0-62.1c0-18.7 15.2-33.9 33.9-33.9c9 0 17.6 3.6 24 9.9zM160 96L96 96c-17.7 0-32 14.3-32 32l0 256c0 17.7 14.3 32 32 32l64 0c17.7 0 32 14.3 32 32s-14.3 32-32 32l-64 0c-53 0-96-43-96-96L0 128C0 75 43 32 96 32l64 0c17.7 0 32 14.3 32 32s-14.3 32-32 32z" />
                  </svg>
                </span>
                <span className="tv-logout-text">{loggingOut ? 'Wait...' : 'Logout'}</span>
              </button>
            </div>
          ) : (
            <NavMenu items={authNavItems} ariaLabel="Authentication navigation" compact />
          )}
        </div>
      </header>

      <main id="main-content" className="container" tabIndex={-1}>
        <Outlet />
      </main>

      <footer className="app-footer">
        <div className="app-footer-inner">
          <div className="app-footer-brand">
            <ShieldLockIcon size={15} />
            <span>TrustVault</span>
          </div>
          <span className="muted">Secure Document Workspace</span>
        </div>
      </footer>
    </div>
  );
}
