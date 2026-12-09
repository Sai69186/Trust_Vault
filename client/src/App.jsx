import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider } from './auth/AuthContext.jsx';
import { useAuth } from './auth/useAuth.js';
import { Layout } from './components/Layout.jsx';
import { ProtectedRoute } from './components/ProtectedRoute.jsx';
import { AdminLogin } from './pages/AdminLogin.jsx';
import { Login } from './pages/Login.jsx';
import { Signup } from './pages/Signup.jsx';
import { MyDocuments } from './pages/MyDocuments.jsx';
import { SharedWithMe } from './pages/SharedWithMe.jsx';
import { Upload } from './pages/Upload.jsx';
import { DocumentDetails } from './pages/DocumentDetails.jsx';
import { AuditLog } from './pages/AuditLog.jsx';
import { AdminAudit } from './pages/AdminAudit.jsx';
import { AdminDocuments } from './pages/AdminDocuments.jsx';
import { NotFound } from './pages/NotFound.jsx';

function HomeRedirect() {
  const { user, loading } = useAuth();
  if (loading) {
    return null;
  }
  return <Navigate to={user?.role === 'admin' ? '/admin/audit' : '/documents'} replace />;
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route element={<Layout />}>
            <Route path="/" element={<HomeRedirect />} />
            <Route path="/login" element={<Login />} />
            <Route path="/signup" element={<Signup />} />
            <Route path="/admin/login" element={<AdminLogin />} />
            <Route path="/admin" element={<Navigate to="/admin/audit" replace />} />
            <Route
              path="/documents"
              element={
                <ProtectedRoute userOnly>
                  <MyDocuments />
                </ProtectedRoute>
              }
            />
            <Route
              path="/shared"
              element={
                <ProtectedRoute userOnly>
                  <SharedWithMe />
                </ProtectedRoute>
              }
            />
            <Route
              path="/upload"
              element={
                <ProtectedRoute userOnly>
                  <Upload />
                </ProtectedRoute>
              }
            />
            <Route
              path="/documents/:id"
              element={
                <ProtectedRoute>
                  <DocumentDetails />
                </ProtectedRoute>
              }
            />
            <Route
              path="/documents/:id/audit"
              element={
                <ProtectedRoute>
                  <AuditLog />
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/audit"
              element={
                <ProtectedRoute requireAdmin>
                  <AdminAudit />
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/documents"
              element={
                <ProtectedRoute requireAdmin>
                  <AdminDocuments />
                </ProtectedRoute>
              }
            />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
