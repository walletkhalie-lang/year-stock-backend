# Year Stock — live backend

Small Node.js backend (no dependencies, Node 18+) that connects the
Year Media Downloader v1.1.0 extension to the live Supabase database.
Written 30 Nov 2026, after the Supabase project "Year Stock" (Singapore,
Free plan) was created and the 5-table schema
(users, subscriptions, license_keys, usage_logs, settings) was run.

## What it does

Implements every endpoint in `../v2-year-media-downloader-paid/DATABASE.md`,
plus one extra the spec implies:

| Endpoint | Who | What |
|---|---|---|
| `POST /auth/register` | Public | Create account (email + name + password, min 6 chars). |
| `POST /auth/login` | Public | Login, returns a 7-day session token. Restricted accounts are blocked. |
| `POST /subscriptions/request` | Logged-in user | `{plan, payment_ref}` → `pending` subscription (Monthly ৳50 / Yearly ৳500). |
| `POST /admin/approve` | Admin | `{subscription_id, plan}` → active 30/365 days + licence key issued. |
| `POST /admin/restrict` | Admin | `{user_id, restricted}` → blocks user, revokes active keys. Unrestrict lifts the block; the old key stays revoked. |
| `POST /admin/grant` | Admin | `{user_id, plan}` → active subscription + key, no payment request. |
| `GET /admin/users` | Admin | Users with licence expiry, latest subscription, free-used-today. |
| `POST /admin/settings` | Admin | Set `bkash_number` / `nagad_number` (shown on the paywall). |
| `GET /settings/payment-numbers` | Public | The bKash / Nagad numbers (empty until the admin sets them). |
| `GET /license/validate` | Extension | By session token, or `?email=&key=`. Returns `{valid, plan, expires_at, days_left, free_remaining}`. Restricted users are never valid. |
| `POST /usage/log` | Logged-in user | Records one metadata generation; enforces the 5-free-per-day tier (Asia/Dhaka day). Paid users have no limit. |
| `GET /health` | Anyone | `{ok: true}` — no database needed. |

Rules kept exactly as agreed: Monthly ৳50 / 30 days, Yearly ৳500 / 365 days,
no lifetime, no other price. Licence key format matches
`tools/generate-key.mjs` (`YS-<expiry base36>-<16 hex>`), so keys issued
here work the same way. One active key per user at a time.

## Deploy — what Arafat still has to decide / provide

1. **Hosting — VERCEL (chosen 30 Nov 2026, apatoto):** ready for Vercel — `vercel.json` + `api/index.mjs` added, `server.mjs` now exports its handler and only listens when not on Vercel, so local `node server.mjs` still works. Deploy: `vercel` in this folder (or import the repo in the Vercel dashboard), then set the env vars below in Vercel → Settings → Environment Variables. No build step.
2. **Supabase keys (privately, never in chat):** the project URL and the
   **service_role** key from the Supabase dashboard (Settings → API).
   The service key stays on the server only — the extension never sees it.
3. **Admin email:** the email that will approve subscriptions. It must
   first register via `POST /auth/register`, then it matches `ADMIN_EMAIL`.
4. **SESSION_SECRET:** any long random string, set once on the server.

```bash
cp .env.example .env   # fill in the four values above, privately
npm start              # listens on $PORT (default 3000)
curl localhost:3000/health
```

## After deploy — extension change (small, not done yet)

v1.1.0 stores login/licences locally in `chrome.storage.local`. To go
live, the side panel must call this backend instead:

- Login screen → `POST /auth/login` (store the token, not the password).
- Licence activate → `GET /license/validate` with the token.
- Paywall numbers → `GET /settings/payment-numbers`.
- Request subscription → `POST /subscriptions/request`.
- Each metadata generation → `POST /usage/log` (the server counts the
  free 5/day; the extension keeps its local counter as a fallback only).
- Admin dashboard → the admin page on the website, calling `/admin/*`
  with the admin's token.

That extension change is the next build step once hosting is chosen.

## Notes / known limits

- Passwords use `crypto.scrypt` (salted). DATABASE.md said bcrypt or
  Supabase Auth; scrypt is Node's built-in equivalent — same
  `password_hash` column, same rule (never plain text).
- Admin is decided by the `ADMIN_EMAIL` env var, because the live schema
  has no admin flag/role column. No schema change was needed.
- The schema was run **without RLS**. Safe only because nothing talks to
  Supabase directly except this backend with the service key. Do not
  expose the anon key for direct table access until RLS policies exist.
- CORS allows `chrome-extension://` origins and `WEBSITE_ORIGIN`. Lock it
  to the real extension id + website before going public.
- The "we provide the Gemini key" model is NOT in this backend — that was
  agreed as a later update, not now.
