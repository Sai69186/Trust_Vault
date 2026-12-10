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
import { AdminDocuments } from './AdminDocuments.jsx';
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

describe('AdminLogin UX', () => {
  it('renders dedicated Admin Portal and rejects standard non-admin accounts', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === '/api/auth/session') {
        return jsonResponse({ user: null }, 200);
      }
      if (url === '/api/csrf-token') {
        return jsonResponse({ csrfToken: 'mock-csrf-token' }, 200);
      }
      if (url === '/api/auth/login' && init.method === 'POST') {
        return jsonResponse(
          { user: { id: 'u-1', username: 'alice', role: 'user' }, token: 'jwt-u' },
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
            <Route path="/documents" element={<div>User Documents Page</div>} />
            <Route path="/admin/audit" element={<div>Admin Audit Page</div>} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    expect(await screen.findByRole('heading', { name: 'Admin Login' })).toBeInTheDocument();
    expect(screen.getByText(/ADMIN PORTAL/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Admin Username'), { target: { value: 'alice' } });
    fireEvent.change(screen.getByLabelText('Admin Password'), {
      target: { value: 'StrongPass123!' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in as Admin' }));

    expect(
      await screen.findByText('Administrator credentials are required for the Admin Portal.')
    ).toBeInTheDocument();
    expect(screen.queryByText('User Documents Page')).not.toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/auth/logout',
      expect.objectContaining({ method: 'POST' })
    );
  });

  it('signs in valid admin credentials and routes to /admin/audit', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === '/api/auth/session') {
        return jsonResponse({ user: null }, 200);
      }
      if (url === '/api/csrf-token') {
        return jsonResponse({ csrfToken: 'mock-csrf-token' }, 200);
      }
      if (url === '/api/auth/login' && init.method === 'POST') {
        return jsonResponse(
          { user: { id: 'a-1', username: 'secadmin', role: 'admin' }, token: 'jwt-a' },
          200
        );
      }
      return jsonResponse({ error: 'Unexpected request' }, 500);
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/admin/login']}>
          <Routes>
            <Route path="/admin/login" element={<AdminLogin />} />
            <Route path="/admin/audit" element={<div>Admin Audit Page</div>} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    fireEvent.change(await screen.findByLabelText('Admin Username'), {
      target: { value: 'secadmin' },
    });
    fireEvent.change(screen.getByLabelText('Admin Password'), {
      target: { value: 'StrongPass123!' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in as Admin' }));

    expect(await screen.findByText('Admin Audit Page')).toBeInTheDocument();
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
          role: 'user',
          autoLogin: true,
        }),
      })
    );
  });

  it('allows selecting admin role with invite code during signup and blocks missing invite code', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === '/api/auth/session') {
        return jsonResponse({ user: null }, 200);
      }
      if (url === '/api/csrf-token') {
        return jsonResponse({ csrfToken: 'mock-csrf-token' }, 200);
      }
      if (url === '/api/auth/signup' && init.method === 'POST') {
        return jsonResponse({ user: { id: 'u-2', username: 'auditor_1', role: 'admin' } }, 201);
      }
      if (url === '/api/auth/login' && init.method === 'POST') {
        return jsonResponse(
          { user: { id: 'u-2', username: 'auditor_1', role: 'admin' }, token: 'jwt-2' },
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

    fireEvent.change(await screen.findByLabelText('Username'), { target: { value: 'auditor_1' } });
    fireEvent.change(screen.getByLabelText('Email'), {
      target: { value: 'auditor@example.com' },
    });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'StrongPass123!' } });
    fireEvent.change(screen.getByLabelText('Confirm password'), {
      target: { value: 'StrongPass123!' },
    });
    fireEvent.change(screen.getByLabelText('Account Role'), { target: { value: 'admin' } });

    fireEvent.click(screen.getByRole('button', { name: 'Create account' }));
    expect(await screen.findByText('Administrator invite code is required.')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Admin Invite Code'), {
      target: { value: 'SecretInvite123!' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Create account' }));

    expect(await screen.findByText('Admin Audit Page')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/auth/signup',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          username: 'auditor_1',
          email: 'auditor@example.com',
          password: 'StrongPass123!',
          role: 'admin',
          autoLogin: true,
          adminInviteCode: 'SecretInvite123!',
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

describe('Logout UX', () => {
  it('disables the Logout button while pending so double-clicking sends only one request', async () => {
    let resolveLogout;
    let logoutCalls = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === '/api/auth/session') {
        return jsonResponse({ user: { id: 'u-1', username: 'alice', role: 'user' } }, 200);
      }
      if (url === '/api/csrf-token') {
        return jsonResponse({ csrfToken: 'mock-csrf-token' }, 200);
      }
      if (url === '/api/auth/logout' && init.method === 'POST') {
        logoutCalls += 1;
        return new Promise((resolve) => {
          resolveLogout = () => resolve(jsonResponse({ ok: true }, 200));
        });
      }
      return jsonResponse({ error: 'Unexpected request' }, 500);
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/documents']}>
          <Routes>
            <Route element={<Layout />}>
              <Route path="/documents" element={<div>Documents Home</div>} />
              <Route path="/login" element={<div>Login Page</div>} />
            </Route>
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    const logoutBtn = await screen.findByRole('button', { name: 'Logout' });
    fireEvent.click(logoutBtn);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Logging out' })).toBeDisabled();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Logging out' }));
    expect(logoutCalls).toBe(1);

    resolveLogout();
    expect(await screen.findByText('Login Page')).toBeInTheDocument();
    expect(logoutCalls).toBe(1);
  });
});

describe('Admin Documents & Revocation UX', () => {
  const docId = '77777777-7777-4777-8777-777777777777';
  const shareId = '88888888-8888-4888-8888-888888888888';

  it('lists all documents for admin with Manage Shares and Audit actions without View/Download', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({
        documents: [
          {
            id: docId,
            title: 'Employee Handbook.pdf',
            mime_type: 'application/pdf',
            size_bytes: 4096,
            created_at: '2026-01-01T00:00:00.000Z',
            owner_username: 'alice',
            share_count: 2,
          },
        ],
      })
    );

    render(
      <MemoryRouter>
        <AdminDocuments />
      </MemoryRouter>
    );

    expect(await screen.findByText('Employee Handbook.pdf')).toBeInTheDocument();
    expect(screen.getByText('alice')).toBeInTheDocument();
    expect(screen.getByText('2 active')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'View' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Download' })).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Manage Shares' })).toHaveAttribute(
      'href',
      `/documents/${docId}`
    );
    expect(screen.getByRole('link', { name: 'Audit' })).toHaveAttribute(
      'href',
      `/documents/${docId}/audit`
    );
  });

  it('allows admin in DocumentDetails to Audit and Revoke user shares while hiding View, Download, Delete, and Share creation', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === `/api/documents/${docId}` && (!init.method || init.method === 'GET')) {
        return jsonResponse({
          id: docId,
          title: 'Shared Policy',
          mime_type: 'application/pdf',
          size_bytes: 2048,
          created_at: '2026-01-01T00:00:00.000Z',
          owner_username: 'alice',
          my_permission: 'admin',
          shares: [
            {
              id: shareId,
              username: 'bob',
              email: 'bob@example.com',
              permission: 'download',
              created_at: '2026-01-01T00:00:00.000Z',
            },
          ],
        });
      }
      if (url === '/api/csrf-token') {
        return jsonResponse({ csrfToken: 'mock-csrf' }, 200);
      }
      if (url === `/api/documents/${docId}/shares/${shareId}` && init.method === 'DELETE') {
        return jsonResponse({ ok: true }, 200);
      }
      return jsonResponse({ error: 'Unexpected' }, 500);
    });

    render(
      <MemoryRouter initialEntries={[`/documents/${docId}`]}>
        <Routes>
          <Route path="/documents/:id" element={<DocumentDetails />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByText('Shared Policy')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'View' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Download' })).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'View Audit Log' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete document' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Share' })).not.toBeInTheDocument();

    expect(screen.getByText('bob')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }));

    const dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Revoke' }));

    expect(await screen.findByText('Revoked access for bob.')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      `/api/documents/${docId}/shares/${shareId}`,
      expect.objectContaining({ method: 'DELETE' })
    );
  });
});
