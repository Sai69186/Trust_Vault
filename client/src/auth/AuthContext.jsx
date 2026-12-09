import { useEffect, useState } from 'react';
import {
  apiFetch,
  clearAuthToken,
  clearCsrfToken,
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
          setUser(data?.user ?? null);
        }
      } catch {
        if (active) {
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

  async function login({ username, password }) {
    const data = await apiFetch('/api/auth/login', {
      method: 'POST',
      body: { username, password },
    });
    // Server regenerates the session ID on login, so drop any pre-login CSRF token
    // and store the session-bound JWT in memory only.
    clearCsrfToken();
    setAuthToken(data.token ?? null);
    setUser(data.user);
    return data.user;
  }

  async function signup({ username, email, password, accountType = 'user', adminInviteCode }) {
    await apiFetch('/api/auth/signup', {
      method: 'POST',
      body: {
        username,
        email,
        password,
        ...(accountType === 'admin' ? { accountType: 'admin', adminInviteCode } : {}),
      },
    });
    // Sign the newly created user in so a fresh regenerated session cookie is issued.
    return login({ username, password });
  }

  async function logout() {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch (err) {
      // If the session already expired or was invalidated (401), still clear local state.
      if (err.status !== 401) {
        throw err;
      }
    } finally {
      clearCsrfToken();
      clearAuthToken();
      setUser(null);
    }
  }

  return (
    <AuthContext.Provider value={{ user, loading, login, signup, logout }}>
      {children}
    </AuthContext.Provider>
  );
}
