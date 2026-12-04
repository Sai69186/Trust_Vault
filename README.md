# TrustVault

Secure document-sharing web application built with Express 5, PostgreSQL, and React + Vite.

## Quick Start

1. Copy `.env.example` to `.env` and fill in `DATABASE_URL` and a random `SESSION_SECRET` (minimum 32 characters).
2. Install dependencies:
   - `npm install`
   - `npm --prefix server install`
   - `npm --prefix client install`
3. Run migrations:
   - `npm --prefix server run migrate`
4. Start both server and client in dev:
   - `npm run dev`
