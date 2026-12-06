/**
 * NOTE: These tests verify client-side UX only (error rendering, conditional
 * visibility of controls, and 404 fallback views). Actual security guarantees
 * (authentication, authorization, RBAC, immediate revocation, CSRF, and audit
 * logging) are enforced and proven by the server test suite.
 */

import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { setAuthToken } from '../api.js';
import { AuthProvider } from '../auth/AuthContext.jsx';
import { AdminAudit } from './AdminAudit.jsx';
import { AuditLog } from './AuditLog.jsx';
import { DocumentDetails } from './DocumentDetails.jsx';
import { Login } from './Login.jsx';
import { MyDocuments } from './MyDocuments.jsx';
import { SharedWithMe } from './SharedWithMe.jsx';
import { Signup } from './Signup.jsx';
import { Upload } from './Upload.jsx';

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
});

describe('Signup, Upload, AuditLog, AdminAudit, XSS escaping & hardened preview UX', () => {
  it('supports 2FA TOTP step when Login receives mfaRequired: true', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === '/api/auth/session') {
        return jsonResponse({ user: null }, 200);
      }
      if (url === '/api/csrf-token') {
        return jsonResponse({ csrfToken: 'mock-csrf-token' }, 200);
      }
      if (url === '/api/auth/login' && init.method === 'POST') {
        const parsed = JSON.parse(init.body);
        if (!parsed.totpCode) {
          return jsonResponse({ mfaRequired: true }, 200);
        }
        return jsonResponse({
          user: { id: 'u-1', username: 'alice', role: 'user' },
          token: 'jwt-token',
        });
      }
      return jsonResponse({ error: 'Unexpected' }, 500);
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/login']}>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route path="/documents" element={<div>Documents Landing</div>} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    fireEvent.change(await screen.findByLabelText('Username'), { target: { value: 'alice' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'Password123!' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    const totpInput = await screen.findByLabelText('Authenticator Code');
    fireEvent.change(totpInput, { target: { value: '123456' } });
    fireEvent.click(screen.getByRole('button', { name: 'Verify & Sign in' }));

    expect(await screen.findByText('Documents Landing')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/auth/login',
      expect.objectContaining({ method: 'POST' })
    );
  });

  it('validates Signup fields and navigates to documents after signup + auto-login', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === '/api/auth/session') return jsonResponse({ user: null });
      if (url === '/api/csrf-token') return jsonResponse({ csrfToken: 'csrf-1' });
      if (url === '/api/auth/signup' && init.method === 'POST') {
        return jsonResponse({ user: { id: 'u-2', username: 'newuser', role: 'user' } }, 201);
      }
      if (url === '/api/auth/login' && init.method === 'POST') {
        return jsonResponse({
          user: { id: 'u-2', username: 'newuser', role: 'user' },
          token: 'jwt-new',
        });
      }
      return jsonResponse({ error: 'Unexpected' }, 500);
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/signup']}>
          <Routes>
            <Route path="/signup" element={<Signup />} />
            <Route path="/documents" element={<div>Documents Home</div>} />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    fireEvent.click(await screen.findByRole('button', { name: 'Create account' }));
    expect(screen.getByText('Username, email, and password are required.')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'newuser' } });
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'new@example.com' } });
    fireEvent.change(screen.getByLabelText('Password'), {
      target: { value: 'StrongPassword123!' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Create account' }));

    expect(await screen.findByText('Documents Home')).toBeInTheDocument();
  });

  it('validates Upload form and submits multipart upload', async () => {
    const newDocId = '99999999-9999-4999-8999-999999999999';
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init = {}) => {
      if (url === '/api/csrf-token') return jsonResponse({ csrfToken: 'csrf-up' });
      if (url === '/api/documents' && init.method === 'POST') {
        return jsonResponse({ document: { id: newDocId } }, 201);
      }
      return jsonResponse({ error: 'Unexpected' }, 500);
    });

    render(
      <MemoryRouter initialEntries={['/upload']}>
        <Routes>
          <Route path="/upload" element={<Upload />} />
          <Route path="/documents/:id" element={<div>Uploaded Doc Page</div>} />
        </Routes>
      </MemoryRouter>
    );

    fireEvent.click(screen.getByRole('button', { name: 'Upload' }));
    expect(screen.getByText('Please select a file to upload.')).toBeInTheDocument();

    const fileInput = screen.getByLabelText(/Document file:/i);
    const validFile = new File(['hello world'], 'notes.txt', { type: 'text/plain' });
    fireEvent.change(fileInput, { target: { files: [validFile] } });
    fireEvent.change(screen.getByLabelText('Title (optional)'), { target: { value: 'My Notes' } });
    fireEvent.click(screen.getByRole('button', { name: 'Upload' }));

    expect(await screen.findByText('Uploaded Doc Page')).toBeInTheDocument();
  });

  it('renders AuditLog and AdminAudit views including chain verification', async () => {
    const docId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (url.startsWith(`/api/documents/${docId}/audit`)) {
        return jsonResponse({
          logs: [
            {
              id: 1,
              occurred_at: '2026-01-01T00:00:00.000Z',
              actor_username: 'alice',
              action: 'upload',
              document_id: docId,
              target_username: null,
              ip: '127.0.0.1',
              details: {},
            },
          ],
        });
      }
      if (url.startsWith('/api/audit?')) {
        return jsonResponse({
          logs: [
            {
              id: 1,
              occurred_at: '2026-01-01T00:00:00.000Z',
              actor_username: 'alice',
              action: 'login',
              document_id: null,
              target_username: null,
              ip: '127.0.0.1',
              details: {},
            },
          ],
        });
      }
      if (url === '/api/audit/verify') {
        return jsonResponse({ ok: true, checked: 1, firstBadId: null });
      }
      return jsonResponse({ error: 'Not found' }, 404);
    });

    render(
      <MemoryRouter initialEntries={[`/documents/${docId}/audit`]}>
        <Routes>
          <Route path="/documents/:id/audit" element={<AuditLog />} />
        </Routes>
      </MemoryRouter>
    );
    expect(await screen.findByText('upload')).toBeInTheDocument();

    render(
      <MemoryRouter initialEntries={['/admin/audit']}>
        <Routes>
          <Route path="/admin/audit" element={<AdminAudit />} />
        </Routes>
      </MemoryRouter>
    );
    expect(await screen.findByText('login')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Verify chain' }));
    expect(
      await screen.findByText(/OK — SHA-256 hash chain verified across 1 rows\./i)
    ).toBeInTheDocument();
  });

  it('escapes <script> payloads in rendered document titles and opens hardened text preview via Bearer fetch', async () => {
    const xssTitle = '<script>alert("xss")</script>';
    const docId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    setAuthToken('in-memory-jwt');

    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (url === '/api/auth/session') {
        return jsonResponse({ user: { id: 'u-1', username: 'alice', role: 'user' } });
      }
      if (url === '/api/documents/mine') {
        return jsonResponse({
          documents: [
            {
              id: docId,
              title: xssTitle,
              size_bytes: 128,
              created_at: '2026-01-01T00:00:00.000Z',
              share_count: 0,
            },
          ],
        });
      }
      if (url === `/api/documents/${docId}/view`) {
        return new Response('Hardened preview body', {
          status: 200,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        });
      }
      return jsonResponse({ error: 'Unexpected' }, 500);
    });

    const { container } = render(
      <AuthProvider>
        <MemoryRouter>
          <MyDocuments />
        </MemoryRouter>
      </AuthProvider>
    );

    expect(await screen.findByText(xssTitle)).toBeInTheDocument();
    expect(container.querySelector('script')).toBeNull();

    fireEvent.click(screen.getByRole('link', { name: 'View' }));
    expect(await screen.findByText('Hardened preview body')).toBeInTheDocument();

    const viewCall = fetchMock.mock.calls.find((c) => c[0] === `/api/documents/${docId}/view`);
    expect(viewCall[1].headers.get('Authorization')).toBe('Bearer in-memory-jwt');
  });
});
