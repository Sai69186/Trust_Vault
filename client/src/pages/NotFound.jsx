import { Link } from 'react-router-dom';

export function NotFound() {
  return (
    <section className="card">
      <h1>Not Found</h1>
      <p className="muted">The requested page does not exist.</p>
      <Link to="/documents">Go to My Documents</Link>
    </section>
  );
}
