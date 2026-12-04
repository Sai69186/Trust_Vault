import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth.js';
import { ShieldLockIcon } from './Icons.jsx';

export function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  async function handleLogout() {
    try {
      await logout();
    } catch (err) {
      console.error('Logout failed:', err.message);
    } finally {
      navigate('/login');
    }
  }

  return (
    <div className="app-shell">
      <header className="navbar">
        <div className="navbar-inner">
          <div className="navbar-left">
            <NavLink to="/documents" className="navbar-brand">
              <span className="brand-mark">
                <ShieldLockIcon size={17} />
              </span>
              <span>TrustVault</span>
            </NavLink>

            {user && (
              <nav className="navbar-links" aria-label="Main navigation">
                <NavLink to="/documents">My documents</NavLink>
                <NavLink to="/shared">Shared with me</NavLink>
                <NavLink to="/upload">Upload</NavLink>
                {/* UX visibility only; the server enforces requireAdmin on /api/audit. */}
                {user.role === 'admin' && <NavLink to="/admin/audit">Admin audit</NavLink>}
              </nav>
            )}
          </div>

          {user ? (
            <div className="navbar-user">
              <div className="user-pill">
                <span className="user-avatar" aria-hidden="true">
                  {user.username.slice(0, 1)}
                </span>
                <span>{user.username}</span>
                <span className={`badge ${user.role === 'admin' ? 'badge-admin' : ''}`}>
                  {user.role}
                </span>
              </div>
              <button type="button" className="btn-nav-logout" onClick={handleLogout}>
                Logout
              </button>
            </div>
          ) : (
            <nav className="navbar-links" aria-label="Authentication navigation">
              <NavLink to="/login">Login</NavLink>
              <NavLink to="/signup">Signup</NavLink>
            </nav>
          )}
        </div>
      </header>

      <main className="container">
        <Outlet />
      </main>
    </div>
  );
}
