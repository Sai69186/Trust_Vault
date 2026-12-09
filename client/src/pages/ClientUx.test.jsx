/**
 * NOTE: These tests verify client-side UX only (error rendering, conditional
 * visibility of controls, and 404 fallback views). Actual security guarantees
 * (authentication, authorization, RBAC, immediate revocation, CSRF, and audit
 * logging) are enforced and proven by the server test suite.
 */

import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { AuthProvider } from '../auth/AuthContext.jsx';
import { Layout } from '../components/Layout.jsx';
import { ProtectedRoute } from '../components/ProtectedRoute.jsx';
import { AdminAudit } from './AdminAudit.jsx';
import { AdminLogin } from './AdminLogin.jsx';
import { DocumentDetails } from './DocumentDetails.jsx';
import { Login } from './Login.jsx';
import { MyDocuments } from './MyDocuments.jsx';
import { SharedWithMe } from './SharedWithMe.jsx';
import { Signup } from './Signup.jsx';

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('Login UX', () => {
  it('displays the error message returned by the server on failed login', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === '/api/auth/session') {
        return jsonResponse({ user: null }, 200);
      }
      if (url === '/api/csrf-token') {
        return jsonResponse({ csrfToken: 'mock-csrf-token' }, 200);
      }
      if (url === '/api/auth/login' && init.method === 'POST') {
        return jsonResponse({ error: 'Invalid username or password' }, 401);
      }
      return jsonResponse({ error: 'Unexpected request' }, 500);
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/login']}>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route path="/documents" element={<div>Documents Page</div>} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    const usernameInput = await screen.findByLabelText('Username');
    const passwordInput = screen.getByLabelText('Password');

    fireEvent.change(usernameInput, { target: { value: 'alice' } });
    fireEvent.change(passwordInput, { target: { value: 'WrongPassword123!' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByText('Invalid username or password')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/auth/login',
      expect.objectContaining({ method: 'POST' })
    );
  });
});

describe('Signup UX', () => {
  it('shows inline field validation errors and blocks submit when inputs fail client checks', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (url === '/api/auth/session') {
        return jsonResponse({ user: null }, 200);
      }
      return jsonResponse({ error: 'Unexpected request' }, 500);
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/signup']}>
          <Routes>
            <Route path="/signup" element={<Signup />} />
            <Route path="/documents" element={<div>Documents Page</div>} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    fireEvent.change(await screen.findByLabelText('Username'), { target: { value: 'ab' } });
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'invalid-email' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'short123' } });
    fireEvent.change(screen.getByLabelText('Confirm password'), {
      target: { value: 'different123' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Create account' }));

    expect(
      await screen.findByText('Username must be between 3 and 30 characters.')
    ).toBeInTheDocument();
    expect(screen.getByText('Enter a valid email address.')).toBeInTheDocument();
    expect(screen.getByText('Password must be at least 10 characters.')).toBeInTheDocument();
    expect(screen.getByText('Passwords do not match.')).toBeInTheDocument();

    expect(fetchMock).not.toHaveBeenCalledWith('/api/auth/signup', expect.anything());
  });

  it('submits valid signup inputs and updates password strength & visibility toggle', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === '/api/auth/session') {
        return jsonResponse({ user: null }, 200);
      }
      if (url === '/api/csrf-token') {
        return jsonResponse({ csrfToken: 'mock-csrf-token' }, 200);
      }
      if (url === '/api/auth/signup' && init.method === 'POST') {
        return jsonResponse({ user: { id: 'u-1', username: 'alice_dev', role: 'user' } }, 201);
      }
      if (url === '/api/auth/login' && init.method === 'POST') {
        return jsonResponse(
          { user: { id: 'u-1', username: 'alice_dev', role: 'user' }, token: 'jwt-1' },
          200
        );
      }
      return jsonResponse({ error: 'Unexpected request' }, 500);
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/signup']}>
          <Routes>
            <Route path="/signup" element={<Signup />} />
            <Route path="/documents" element={<div>Documents Page</div>} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    const usernameInput = await screen.findByLabelText('Username');
    const passwordInput = screen.getByLabelText('Password');

    fireEvent.change(usernameInput, { target: { value: '  alice_dev  ' } });
    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'alice@example.com' },
    });
    fireEvent.change(passwordInput, { target: { value: 'StrongPass123!' } });
    fireEvent.change(screen.getByLabelText('Confirm password'), {
      target: { value: 'StrongPass123!' },
    });

    expect(screen.getByText('Strength: Strong')).toBeInTheDocument();
    expect(passwordInput).toHaveAttribute('type', 'password');
    fireEvent.click(screen.getByRole('button', { name: 'Show password' }));
    expect(passwordInput).toHaveAttribute('type', 'text');

    fireEvent.click(screen.getByRole('button', { name: 'Create account' }));

    expect(await screen.findByText('Documents Page')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/auth/signup',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          username: 'alice_dev',
          email: 'alice@example.com',
          password: 'StrongPass123!',
        }),
      })
    );
  });

  it('requires invite code when Admin role is selected and routes verified admin to /admin/audit', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === '/api/auth/session') {
        return jsonResponse({ user: null }, 200);
      }
      if (url === '/api/csrf-token') {
        return jsonResponse({ csrfToken: 'mock-csrf-token' }, 200);
      }
      if (url === '/api/auth/signup' && init.method === 'POST') {
        return jsonResponse({ user: { id: 'a-2', username: 'sec_admin', role: 'admin' } }, 201);
      }
      if (url === '/api/auth/login' && init.method === 'POST') {
        return jsonResponse(
          { user: { id: 'a-2', username: 'sec_admin', role: 'admin' }, token: 'jwt-admin' },
          200
        );
      }
      return jsonResponse({ error: 'Unexpected request' }, 500);
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/signup']}>
          <Routes>
            <Route path="/signup" element={<Signup />} />
            <Route path="/admin/audit" element={<div>Admin Audit Page</div>} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    const roleSelect = await screen.findByLabelText('Account role');
    fireEvent.change(roleSelect, { target: { value: 'admin' } });

    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'sec_admin' } });
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'sec@example.com' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'StrongPass123!' } });
    fireEvent.change(screen.getByLabelText('Confirm password'), {
      target: { value: 'StrongPass123!' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Create account' }));
    expect(await screen.findByText('Admin invite code is required.')).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalledWith('/api/auth/signup', expect.anything());

    fireEvent.change(screen.getByLabelText('Admin invite code'), {
      target: { value: 'SuperSecretAdminInvite2026' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Create account' }));

    expect(await screen.findByText('Admin Audit Page')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/auth/signup',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          username: 'sec_admin',
          email: 'sec@example.com',
          password: 'StrongPass123!',
          accountType: 'admin',
          adminInviteCode: 'SuperSecretAdminInvite2026',
        }),
      })
    );
  });
});

describe('DocumentDetails UX', () => {
  const docId = '33333333-3333-4333-8333-333333333333';

  function renderDocumentDetails() {
    return render(
      <MemoryRouter initialEntries={[`/documents/${docId}`]}>
        <Routes>
          <Route path="/documents/:id" element={<DocumentDetails />} />
          <Route path="/login" element={<div>Login Page</div>} />
        </Routes>
      </MemoryRouter>
    );
  }

  it("hides Download, Share, Revoke, and Delete controls when my_permission is 'view'", async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({
        id: docId,
        title: 'View Only Doc',
        mime_type: 'text/plain',
        size_bytes: 512,
        created_at: '2026-01-01T00:00:00.000Z',
        owner_username: 'alice',
        my_permission: 'view',
      })
    );

    renderDocumentDetails();

    expect(await screen.findByRole('heading', { name: 'View Only Doc' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'View' })).toBeInTheDocument();

    expect(screen.queryByRole('link', { name: 'Download' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Share' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Revoke' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete document' })).not.toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Share Document' })).not.toBeInTheDocument();
  });

  it("shows Download but still hides Share, Revoke, and Delete when my_permission is 'download'", async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({
        id: docId,
        title: 'Downloadable Doc',
        mime_type: 'application/pdf',
        size_bytes: 2048,
        created_at: '2026-01-01T00:00:00.000Z',
        owner_username: 'alice',
        my_permission: 'download',
      })
    );

    renderDocumentDetails();

    expect(await screen.findByRole('heading', { name: 'Downloadable Doc' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'View' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Download' })).toBeInTheDocument();

    expect(screen.queryByRole('button', { name: 'Share' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Revoke' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete document' })).not.toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Share Document' })).not.toBeInTheDocument();
  });

  it("shows Download, Share, Revoke, and Delete controls when my_permission is 'owner'", async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({
        id: docId,
        title: 'Owner Doc',
        mime_type: 'text/plain',
        size_bytes: 1024,
        created_at: '2026-01-01T00:00:00.000Z',
        owner_username: 'alice',
        my_permission: 'owner',
        shares: [
          {
            id: '44444444-4444-4444-8444-444444444444',
            username: 'bob',
            email: 'bob@example.com',
            permission: 'view',
            created_at: '2026-01-02T00:00:00.000Z',
          },
        ],
      })
    );

    renderDocumentDetails();

    expect(await screen.findByRole('heading', { name: 'Owner Doc' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Download' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Share' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Revoke' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Delete document' })).toBeInTheDocument();
  });

  it('renders the not-found page when the API returns 404', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse({ error: 'Not found' }, 404));

    renderDocumentDetails();

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Document not found' })).toBeInTheDocument();
    });
    expect(
      screen.getByText('This document does not exist or you do not have access to it.')
    ).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Back to My documents' })).toHaveAttribute(
      'href',
      '/documents'
    );
  });

  it('requires confirmation dialog before deleting a document', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === `/api/documents/${docId}` && (!init.method || init.method === 'GET')) {
        return jsonResponse({
          id: docId,
          title: 'Owner Doc',
          mime_type: 'text/plain',
          size_bytes: 1024,
          created_at: '2026-01-01T00:00:00.000Z',
          owner_username: 'alice',
          my_permission: 'owner',
          shares: [],
        });
      }
      if (url === '/api/csrf-token') {
        return jsonResponse({ csrfToken: 'mock-csrf' }, 200);
      }
      if (url === `/api/documents/${docId}` && init.method === 'DELETE') {
        return jsonResponse({ ok: true }, 200);
      }
      return jsonResponse({ error: 'Unexpected' }, 500);
    });

    render(
      <MemoryRouter initialEntries={[`/documents/${docId}`]}>
        <Routes>
          <Route path="/documents/:id" element={<DocumentDetails />} />
          <Route path="/documents" element={<div>My Documents List</div>} />
        </Routes>
      </MemoryRouter>
    );

    const deleteBtn = await screen.findByRole('button', { name: 'Delete document' });
    fireEvent.click(deleteBtn);

    const dialog = screen.getByRole('dialog');
    expect(within(dialog).getByText('Delete document?')).toBeInTheDocument();

    // Cancelling closes dialog without calling DELETE
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalledWith(
      `/api/documents/${docId}`,
      expect.objectContaining({ method: 'DELETE' })
    );

    // Re-open and confirm DELETE
    fireEvent.click(screen.getByRole('button', { name: 'Delete document' }));
    const confirmDialog = screen.getByRole('dialog');
    fireEvent.click(within(confirmDialog).getByRole('button', { name: 'Delete' }));

    expect(await screen.findByText('My Documents List')).toBeInTheDocument();
  });
});

describe('Lists UX (empty states & permission badges)', () => {
  it('shows "Nothing shared with you yet" when SharedWithMe has no entries', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse({ documents: [] }));

    render(
      <MemoryRouter>
        <SharedWithMe />
      </MemoryRouter>
    );

    expect(await screen.findByText('Nothing shared with you yet')).toBeInTheDocument();
  });

  it('shows an owner badge and human-readable file size in MyDocuments', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({
        documents: [
          {
            id: '55555555-5555-4555-8555-555555555555',
            title: 'Audit Memo',
            size_bytes: 2048,
            created_at: '2026-01-01T00:00:00.000Z',
            share_count: 1,
          },
        ],
      })
    );

    render(
      <MemoryRouter>
        <MyDocuments />
      </MemoryRouter>
    );

    expect(await screen.findByText('Audit Memo')).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getByText('owner')).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getByText('2.0 KB')).toBeInTheDocument();
  });

  it('filters MyDocuments by title search and clears search', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({
        documents: [
          {
            id: '55555555-5555-4555-8555-555555555555',
            title: 'Board Deck',
            size_bytes: 2048,
            created_at: '2026-01-01T00:00:00.000Z',
            share_count: 1,
          },
          {
            id: '66666666-6666-4666-8666-666666666666',
            title: 'Payroll Report',
            size_bytes: 4096,
            created_at: '2026-01-02T00:00:00.000Z',
            share_count: 0,
          },
        ],
      })
    );

    render(
      <MemoryRouter>
        <MyDocuments />
      </MemoryRouter>
    );

    expect(await screen.findByText('Board Deck')).toBeInTheDocument();
    expect(screen.getByText('Payroll Report')).toBeInTheDocument();

    const searchInput = screen.getByLabelText('Search my documents');
    fireEvent.change(searchInput, { target: { value: 'Board' } });

    expect(screen.getByText('Board Deck')).toBeInTheDocument();
    expect(screen.queryByText('Payroll Report')).not.toBeInTheDocument();
  });

  it('filters SharedWithMe by permission level', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({
        documents: [
          {
            id: '77777777-7777-4777-8777-777777777777',
            title: 'View Spec',
            owner_username: 'alice',
            my_permission: 'view',
            created_at: '2026-01-01T00:00:00.000Z',
          },
          {
            id: '88888888-8888-4888-8888-888888888888',
            title: 'Download Bundle',
            owner_username: 'alice',
            my_permission: 'download',
            created_at: '2026-01-02T00:00:00.000Z',
          },
        ],
      })
    );

    render(
      <MemoryRouter>
        <SharedWithMe />
      </MemoryRouter>
    );

    expect(await screen.findByText('View Spec')).toBeInTheDocument();
    expect(screen.getByText('Download Bundle')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'download' }));
    expect(screen.queryByText('View Spec')).not.toBeInTheDocument();
    expect(screen.getByText('Download Bundle')).toBeInTheDocument();
  });

  it('filters MyDocuments by sharing status and shows file type badges', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({
        documents: [
          {
            id: '55555555-5555-4555-8555-555555555555',
            title: 'Board Deck.pdf',
            mime_type: 'application/pdf',
            size_bytes: 2048,
            created_at: '2026-01-01T00:00:00.000Z',
            share_count: 1,
          },
          {
            id: '66666666-6666-4666-8666-666666666666',
            title: 'Private Notes.txt',
            mime_type: 'text/plain',
            size_bytes: 512,
            created_at: '2026-01-02T00:00:00.000Z',
            share_count: 0,
          },
        ],
      })
    );

    render(
      <MemoryRouter>
        <MyDocuments />
      </MemoryRouter>
    );

    expect(await screen.findByText('Board Deck.pdf')).toBeInTheDocument();
    const table = screen.getByRole('table');
    expect(within(table).getByText('PDF')).toBeInTheDocument();
    expect(within(table).getByText('TXT')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Private' }));
    expect(screen.queryByText('Board Deck.pdf')).not.toBeInTheDocument();
    expect(screen.getByText('Private Notes.txt')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Shared' }));
    expect(screen.getByText('Board Deck.pdf')).toBeInTheDocument();
    expect(screen.queryByText('Private Notes.txt')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Cards' }));
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
    expect(screen.getByText('Board Deck.pdf')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Ledger' }));
    expect(screen.getByRole('table')).toBeInTheDocument();
  });
});

describe('AdminAudit UX', () => {
  it('shows global audit events and all documents shared across members', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (String(url).startsWith('/api/audit/shares')) {
        return jsonResponse({
          shares: [
            {
              id: 's-1',
              document_id: 'd-1',
              document_title: 'Q4 Budget.pdf',
              document_deleted: false,
              owner_username: 'alice',
              shared_with_username: 'bob',
              shared_with_email: 'bob@example.com',
              granted_by_username: 'alice',
              permission: 'download',
              created_at: '2026-01-03T00:00:00.000Z',
              revoked_at: null,
            },
          ],
          page: 1,
          per_page: 50,
        });
      }
      if (String(url).startsWith('/api/audit?')) {
        return jsonResponse({
          logs: [
            {
              id: 10,
              occurred_at: '2026-01-03T00:00:00.000Z',
              actor_username: 'alice',
              action: 'share',
              document_id: 'd-1',
              document_title: 'Q4 Budget.pdf',
              target_username: 'bob',
              ip: '127.0.0.1',
              details: { permission: 'download' },
            },
          ],
          page: 1,
          per_page: 50,
        });
      }
      return jsonResponse({ error: 'Unexpected' }, 500);
    });

    render(
      <MemoryRouter>
        <AdminAudit />
      </MemoryRouter>
    );

    expect(await screen.findByText('Q4 Budget.pdf')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Shared Across Members/i }));

    expect(await screen.findByText('bob')).toBeInTheDocument();
    expect(screen.getByText('Active')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Audit' })).toHaveAttribute(
      'href',
      '/documents/d-1/audit'
    );
  });
});

describe('AdminLogin UX', () => {
  it('blocks standard non-admin accounts on the Admin Portal and routes valid admins to /admin/audit', async () => {
    let loginAttempt = 0;
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === '/api/auth/session') {
        return jsonResponse({ user: null }, 200);
      }
      if (url === '/api/csrf-token') {
        return jsonResponse({ csrfToken: 'mock-csrf-token' }, 200);
      }
      if (url === '/api/auth/login' && init.method === 'POST') {
        loginAttempt += 1;
        if (loginAttempt === 1) {
          return jsonResponse({ user: { id: 'u-1', username: 'alice', role: 'user' } }, 200);
        }
        return jsonResponse(
          { user: { id: 'a-1', username: 'admin', role: 'admin' }, token: 'admin-jwt' },
          200
        );
      }
      if (url === '/api/auth/logout' && init.method === 'POST') {
        return jsonResponse({ ok: true }, 200);
      }
      return jsonResponse({ error: 'Unexpected request' }, 500);
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/admin/login']}>
          <Routes>
            <Route path="/admin/login" element={<AdminLogin />} />
            <Route path="/admin/audit" element={<div>Admin Console Page</div>} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    const usernameInput = await screen.findByLabelText('Admin Username');
    const passwordInput = screen.getByLabelText('Admin Password');

    fireEvent.change(usernameInput, { target: { value: 'alice' } });
    fireEvent.change(passwordInput, { target: { value: 'UserPass123!' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in as Admin' }));

    expect(
      await screen.findByText('Administrator credentials are required for the Admin Portal.')
    ).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/auth/logout',
      expect.objectContaining({ method: 'POST' })
    );

    fireEvent.change(usernameInput, { target: { value: 'admin' } });
    fireEvent.change(passwordInput, { target: { value: 'AdminVault2026!' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in as Admin' }));

    expect(await screen.findByText('Admin Console Page')).toBeInTheDocument();
  });

  it('shows only Admin Audit navigation for admins and redirects /documents to /admin/audit', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (url === '/api/auth/session') {
        return jsonResponse({ user: { id: 'a-1', username: 'admin', role: 'admin' } }, 200);
      }
      return jsonResponse({ error: 'Unexpected request' }, 500);
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/documents']}>
          <Routes>
            <Route element={<Layout />}>
              <Route
                path="/documents"
                element={
                  <ProtectedRoute userOnly>
                    <div>User Documents Page</div>
                  </ProtectedRoute>
                }
              />
              <Route
                path="/admin/audit"
                element={
                  <ProtectedRoute requireAdmin>
                    <div>Admin Only Audits</div>
                  </ProtectedRoute>
                }
              />
            </Route>
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    expect(await screen.findByText('Admin Only Audits')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Admin Audit' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'My documents' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Shared with me' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Upload' })).not.toBeInTheDocument();
  });
});
