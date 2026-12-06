import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';
import { afterEach, beforeEach, vi } from 'vitest';
import { clearAuthToken, clearCsrfToken } from '../api.js';

beforeEach(() => {
  clearCsrfToken();
  clearAuthToken();
});

afterEach(() => {
  cleanup();
  clearCsrfToken();
  clearAuthToken();
  vi.restoreAllMocks();
});
