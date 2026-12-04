import { Link, Outlet, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext.jsx';

export function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  async function handleLogout() {
    try {
      await logout();
    } finally {
      navigate('/login');
    }
  }

  return (
    <div className="app-shell">
      <header className="navbar">
        <div className="navbar-links">
          <Link to="/documents" className="navbar-brand">
            TrustVault
          </Link>

          {user && (
            <nav className="navbar-links" aria-label="Main navigation">
              <Link to="/documents">My documents</Link>
              <Link to="/shared">Shared with me</Link>
              <Link to="/upload">Upload</Link>
              {/* UX visibility only; the server enforces requireAdmin on /api/audit. */}
              {user.role === 'admin' && <Link to="/admin/audit">Admin audit</Link>}
            </nav>
          )}
        </div>

        {user ? (
          <div className="navbar-user">
            <span>
              {user.username}{' '}
              <span className={`badge ${user.role === 'admin' ? 'badge-admin' : ''}`}>
                {user.role}
              </span>
            </span>
            <button type="button" className="btn-secondary" onClick={handleLogout}>
              Logout
            </button>
          </div>
        ) : (
          <nav className="navbar-links" aria-label="Authentication navigation">
            <Link to="/login">Login</Link>
            <Link to="/signup">Signup</Link>
          </nav>
        )}
      </header>

      <main className="container">
        <Outlet />
      </main>
    </div>
  );
}
