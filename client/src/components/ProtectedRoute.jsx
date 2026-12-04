import { Navigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext.jsx';

export function ProtectedRoute({ children, requireAdmin = false }) {
  const { user, loading } = useAuth();

  if (loading) {
    return <p className="muted">Checking session...</p>;
  }

  // Note: this is UX only; the API enforces access on every request.
  if (!user) {
    return <Navigate to="/login" replace />;
  }

  // Note: this is UX only; the API enforces access on every request.
  if (requireAdmin && user.role !== 'admin') {
    return <Navigate to="/documents" replace />;
  }

  return children;
}
