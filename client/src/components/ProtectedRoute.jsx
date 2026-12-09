import { Navigate } from 'react-router-dom';
import { useAuth } from '../auth/useAuth.js';
import { LoadingState } from './UiFeedback.jsx';

export function ProtectedRoute({ children, requireAdmin = false, userOnly = false }) {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <section className="card">
        <LoadingState message="Checking session..." />
      </section>
    );
  }

  // Note: this is UX only; the API enforces access on every request.
  if (!user) {
    return <Navigate to={requireAdmin ? '/admin/login' : '/login'} replace />;
  }

  // Note: this is UX only; the API enforces access on every request.
  if (requireAdmin && user.role !== 'admin') {
    return <Navigate to="/documents" replace />;
  }

  if (userOnly && user.role === 'admin') {
    return <Navigate to="/admin/audit" replace />;
  }

  return children;
}
