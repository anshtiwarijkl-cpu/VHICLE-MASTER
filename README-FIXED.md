# ScannerAPI Secure — Fixed Package

## Important URLs

- Login: `/login.html`
- Dashboard after successful authentication: `/dashboard.html`
- Dashboard alias: `/dashboard`
- Legacy compatibility alias: `/public/dashboard.html`

`/public/dashboard.html` is redirected to `/dashboard.html`; it does not expose the dashboard without authentication.

## Why "Cannot GET /public/dashboard.html" happened

Express `express.static(public)` makes `public/` the web root. Therefore the physical file:

`public/dashboard.html`

is normally served at:

`/dashboard.html`

The fixed server also provides `/public/dashboard.html` as a compatibility redirect.

## Deployment

1. Install dependencies:
   `npm install`
2. Set all required environment variables from `.env.example`.
3. For production, prefer `ADMIN_PASSWORD_HASH` instead of a plaintext `ADMIN_PASSWORD`.
4. Deploy the project root containing `index.js`, `public/`, `package.json`, and `vercel.json`.
5. Open `/login.html`, authenticate, complete TOTP if enabled, then the server creates the HttpOnly session cookie and redirects to `/dashboard.html`.

## Session notes

The session is stored in Firebase Realtime Database, not in process memory, so it works across serverless instances. The dashboard response is marked `no-store` to avoid stale protected-page caching.

Do not put secrets in frontend JavaScript or HTML.
