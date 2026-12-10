import { useEffect, useRef, useState } from 'react';
import {
  apiFetch,
  clearAuthToken,
  clearCsrfToken,
  prefetchCsrfToken,
  setAuthToken,
  setUnauthorizedHandler,
} from '../api.js';
import { AuthContext } from './useAuth.js';

/**
 * Holds authentication state in React memory only (never localStorage or sessionStorage).
 * Security Note: Client state is for UI rendering only; the server verifies the
 * httpOnly session cookie and loads user/role fresh from PostgreSQL on every request.
 */
export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const logoutPromiseRef = useRef(null);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      clearCsrfToken();
      clearAuthToken();
      setUser(null);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    let active = true;

    async function loadCurrentUser() {
      try {
        const data = await apiFetch('/api/auth/session');
        if (active) {
          if (data?.user) {
            setAuthToken(data.token ?? null);
            setUser(data.user);
          } else {
            setAuthToken(null);
            setUser(null);
            prefetchCsrfToken();
          }
        }
      } catch {
        if (active) {
          setAuthToken(null);
          setUser(null);
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    loadCurrentUser();
    return () => {
      active = false;
    };
  }, []);

  async function login({ username, password, requiredRole } = {}) {
    const data = await apiFetch('/api/auth/login', {
      method: 'POST',
      body: { username, password },
    });

    if (requiredRole && data.user?.role !== requiredRole) {
      // Clean up the server session immediately without ever populating React user state,
      // preventing transient route redirects that mount protected pages mid-logout.
      try {
        await apiFetch('/api/auth/logout', {
          method: 'POST',
          headers: data.token ? { Authorization: `Bearer ${data.token}` } : {},
        });
      } catch {
        // Ignore cleanup errors and ensure client memory stays cleared.
      }
      clearCsrfToken();
      clearAuthToken();
      throw new Error('Administrator credentials are required for the Admin Portal.');
    }

    // Server regenerates the session ID on login, so drop any pre-login CSRF token
    // and store the session-bound JWT in memory only.
    clearCsrfToken();
    setAuthToken(data.token ?? null);
    setUser(data.user);
    return data.user;
  }

  async function signup({ username, email, password, role = 'user', adminInviteCode }) {
    const body = {
      username,
      email,
      password,
      role,
      autoLogin: true,
    };
    if (role === 'admin' && adminInviteCode) {
      body.adminInviteCode = adminInviteCode;
    }

    const created = await apiFetch('/api/auth/signup', {
      method: 'POST',
      body,
    });
    if (role && created?.user?.role && created.user.role !== role) {
      throw new Error(
        `Requested "${role}" account, but the server created "${created.user.role}". Please ensure the backend server is up to date.`
      );
    }
    if (created?.token) {
      clearCsrfToken();
      setAuthToken(created.token);
      setUser(created.user);
      return created.user;
    }
    // Fallback for test mocks or callers that omit token on signup.
    return login({ username, password, requiredRole: role === 'admin' ? 'admin' : undefined });
  }

  async function logout() {
    if (logoutPromiseRef.current) {
      return logoutPromiseRef.current;
    }

    const pending = (async () => {
      try {
        await apiFetch('/api/auth/logout', { method: 'POST' });
      } catch (err) {
        // If the session already expired or was invalidated (401/403), still clear local state.
        if (err.status !== 401 && err.status !== 403) {
          throw err;
        }
      } finally {
        clearCsrfToken();
        clearAuthToken();
        setUser(null);
      }
    })();

    logoutPromiseRef.current = pending;
    try {
      return await pending;
    } finally {
      logoutPromiseRef.current = null;
    }
  }

  return (
    <AuthContext.Provider value={{ user, loading, login, signup, logout }}>
      {children}
    </AuthContext.Provider>
  );
}
