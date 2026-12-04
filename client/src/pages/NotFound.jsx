import { Link } from 'react-router-dom';
import { ShieldLockIcon } from '../components/Icons.jsx';

export function NotFound() {
  return (
    <div className="auth-container">
      <section className="card auth-card">
        <div className="auth-header">
          <div className="auth-icon">
            <ShieldLockIcon size={22} />
          </div>
          <h1>Not Found</h1>
          <p className="page-subtitle">The requested page does not exist or has moved.</p>
        </div>
        <Link to="/documents" className="btn btn-full">
          Go to My Documents
        </Link>
      </section>
    </div>
  );
}
