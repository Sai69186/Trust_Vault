import { createContext, useContext, useEffect, useState } from 'react';
import { apiFetch, clearCsrfToken } from '../api.js';

const AuthContext = createContext(null);

/**
 * Holds authentication state in React memory only (never localStorage or sessionStorage).
 * Security Note: Client state is for UI rendering only; the server verifies the
 * httpOnly session cookie and loads user/role fresh from PostgreSQL on every request.
 */
export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;

    async function loadCurrentUser() {
      try {
        const data = await apiFetch('/api/auth/me');
        if (active) {
          setUser(data.user);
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
    // Server regenerates the session ID on login, so drop any pre-login CSRF token.
    clearCsrfToken();
    setUser(data.user);
    return data.user;
  }

  async function signup({ username, email, password }) {
    await apiFetch('/api/auth/signup', {
      method: 'POST',
      body: { username, email, password },
    });
    // Sign the newly created user in so a fresh regenerated session cookie is issued.
    return login({ username, password });
  }

  async function logout() {
    await apiFetch('/api/auth/logout', { method: 'POST' });
    clearCsrfToken();
    setUser(null);
  }

  return (
    <AuthContext.Provider value={{ user, loading, login, signup, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
