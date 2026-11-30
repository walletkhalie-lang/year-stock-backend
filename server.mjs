// Year Stock — small live backend (Node.js, no dependencies)
// Connects the Year Media Downloader v1.1.0 extension to the live Supabase
// database (project "Year Stock", Singapore, Free plan — created 30 Nov 2026).
//
// Implements exactly the API in ../v2-year-media-downloader-paid/DATABASE.md:
//   POST /auth/register, POST /auth/login
//   POST /subscriptions/request
//   POST /admin/approve, POST /admin/restrict, POST /admin/grant
//   GET  /admin/users, POST /admin/settings
//   GET  /settings/payment-numbers, GET /license/validate
//   POST /usage/log  (extra: records one metadata generation so the
//                     server can count the 5-free-per-day tier)
//   GET  /health
//
// Run:  SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... ADMIN_EMAIL=...
//       SESSION_SECRET=... node server.mjs
// Node 18+ (uses built-in fetch + crypto only). No npm install needed.
//
// SECURITY — read before deploying:
//  - SUPABASE_SERVICE_ROLE_KEY is server-only. Never put it in the
//    extension, never commit it, never send it in chat. The extension
//    talks ONLY to this backend, never directly to Supabase.
//  - Passwords are hashed with crypto.scrypt (salted). DATABASE.md says
//    bcrypt or Supabase Auth; scrypt is the built-in equivalent — same
//    `password_hash` column, same rule: never store plain passwords.
//  - Admin is decided by ADMIN_EMAIL (env): a logged-in user whose email
//    matches ADMIN_EMAIL gets admin rights. The admin must first register
//    that email via POST /auth/register (or be inserted in the users
//    table). The schema has no admin flag/role column, so no schema
//    change was needed.
//  - The live schema was run WITHOUT Supabase RLS (30 Nov 2026). That is
//    safe only because nothing talks to Supabase directly except this
//    backend with the service key. Do not expose the anon key for
//    direct table access until RLS policies are added.
//  - CORS allows chrome-extension:// origins (the extension) plus the
//    website origin set in WEBSITE_ORIGIN. Lock ALLOWED_ORIGINS down
//    to the real extension id + website before going public.

import { createServer } from 'node:http';
import { randomBytes, scryptSync, timingSafeEqual, createHmac } from 'node:crypto';

const PORT = Number(process.env.PORT || 3000);
const SUPABASE_URL = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
const SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const WEBSITE_ORIGIN = (process.env.WEBSITE_ORIGIN || '').trim();
const FREE_PER_DAY = 5;

const PLANS = {
  monthly: { days: 30, amount: 50 },
  yearly: { days: 365, amount: 500 },
};

if (!SUPABASE_URL || !SERVICE_KEY || !SESSION_SECRET) {
  console.error('Missing env: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY and SESSION_SECRET are all required.');
  if (!process.env.VERCEL) process.exit(1);
}
if (!ADMIN_EMAIL) console.warn('Warning: ADMIN_EMAIL is not set — nobody can use the admin endpoints.');

// ---------- Supabase REST (PostgREST) helpers ----------
async function sb(path, { method = 'GET', body, params } = {}) {
  const url = new URL(SUPABASE_URL + '/rest/v1/' + path);
  if (params) for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
  const res = await fetch(url, {
    method,
    headers: {
      apikey: SERVICE_KEY,
      Authorization: `Bearer ${SERVICE_KEY}`,
      'Content-Type': 'application/json',
      Prefer: method === 'POST' ? 'return=representation' : undefined,
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* non-JSON error */ }
  if (!res.ok) {
    const msg = (data && (data.message || data.hint)) || text || `Supabase error ${res.status}`;
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return data;
}
const eq = (v) => `eq.${encodeURIComponent(v)}`;

// ---------- passwords (scrypt) + session tokens (HMAC) ----------
function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const hash = scryptSync(password, salt, 64).toString('hex');
  return `scrypt:${salt}:${hash}`;
}
function checkPassword(password, stored) {
  try {
    const [, salt, hash] = stored.split(':');
    const mine = scryptSync(password, salt, 64);
    return timingSafeEqual(mine, Buffer.from(hash, 'hex'));
  } catch { return false; }
}
function signToken(user) {
  const payload = Buffer.from(JSON.stringify({
    sub: user.id, email: user.email,
    admin: user.email.toLowerCase() === ADMIN_EMAIL,
    exp: Date.now() + 7 * 86400000, // 7-day session
  })).toString('base64url');
  const sig = createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}
function verifyToken(token) {
  if (!token) return null;
  const [payload, sig] = String(token).split('.');
  if (!payload || !sig) return null;
  const want = createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  if (sig.length !== want.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(want))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return data.exp > Date.now() ? data : null;
  } catch { return null; }
}

// ---------- licence keys (same format as tools/generate-key.mjs) ----------
function generateKey(expiresAt) {
  const expiryPart = expiresAt.getTime().toString(36).toUpperCase();
  const randomPart = randomBytes(8).toString('hex').toUpperCase();
  return `YS-${expiryPart}-${randomPart}`;
}

// ---------- free tier: Asia/Dhaka calendar day ----------
function dhakaDate(d = new Date()) {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Dhaka', year: 'numeric', month: '2-digit', day: '2-digit',
  }).format(d); // YYYY-MM-DD
}
async function freeUsedToday(userId) {
  const today = dhakaDate();
  // created_at is timestamptz (UTC). A Dhaka day starts 18:00 UTC the day
  // before, so fetch rows from today 00:00 Dhaka and filter the upper
  // bound in JS (PostgREST takes one range filter per column cleanly).
  const start = new Date(`${today}T00:00:00+06:00`).toISOString();
  const end = new Date(new Date(start).getTime() + 86400000).toISOString();
  const rows = await sb('usage_logs', {
    params: {
      user_id: eq(userId), action: eq('metadata_generate'),
      created_at: `gte.${start}`, select: 'created_at',
    },
  }).catch(() => []);
  return (Array.isArray(rows) ? rows : [])
    .filter((r) => new Date(r.created_at).toISOString() < end).length;
}
async function validLicence(userId) {
  const keys = await sb('license_keys', {
    params: {
      user_id: eq(userId), status: eq('active'),
      expires_at: `gt.${new Date().toISOString()}`,
      select: 'id,key,plan,expires_at,status', order: 'expires_at.desc', limit: 1,
    },
  });
  return Array.isArray(keys) && keys.length ? keys[0] : null;
}
async function getUserByEmail(email) {
  const rows = await sb('users', { params: { email: eq(email.toLowerCase()), select: 'id,email,name,password_hash,status,created_at', limit: 1 } });
  return Array.isArray(rows) && rows.length ? rows[0] : null;
}
async function getUserById(id) {
  const rows = await sb('users', { params: { id: eq(id), select: 'id,email,name,status,created_at', limit: 1 } });
  return Array.isArray(rows) && rows.length ? rows[0] : null;
}
async function revokeActiveKeys(userId) {
  const keys = await sb('license_keys', { params: { user_id: eq(userId), status: eq('active'), select: 'id' } });
  for (const k of keys || []) {
    await sb(`license_keys?id=${eq(k.id)}`, { method: 'PATCH', body: { status: 'revoked' } });
  }
}
async function issueLicence(userId, plan, startedAt) {
  const days = PLANS[plan].days;
  const expiresAt = new Date(startedAt.getTime() + days * 86400000);
  await revokeActiveKeys(userId); // one active key per user at a time
  const rows = await sb('license_keys', {
    method: 'POST',
    body: { user_id: userId, key: generateKey(expiresAt), plan, expires_at: expiresAt.toISOString(), status: 'active' },
  });
  return Array.isArray(rows) ? rows[0] : rows;
}

// ---------- HTTP plumbing ----------
function send(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 1e6) req.destroy(); });
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch { resolve({}); } });
  });
}
function auth(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : (req.headers['x-session-token'] || '');
  return verifyToken(token);
}
function requireAdmin(req, res) {
  const me = auth(req);
  if (!me) { send(res, 401, { error: 'Login required.' }); return null; }
  if (!me.admin) { send(res, 403, { error: 'Admin only.' }); return null; }
  return me;
}

const handleRequest = async (req, res) => {
  // CORS: extension + website only (tighten ALLOWED_ORIGINS in production).
  const origin = req.headers.origin || '';
  const allowed = !origin || origin.startsWith('chrome-extension://')
    || (WEBSITE_ORIGIN && origin === WEBSITE_ORIGIN);
  if (allowed && origin) res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Session-Token');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS');
  if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

  const url = new URL(req.url, 'http://localhost');
  const path = url.searchParams.get('path') || url.pathname;
  const body = (req.method === 'POST' || req.method === 'PATCH') ? await readBody(req) : {};
  try {
    // ----- health -----
    if (path === '/health' && req.method === 'GET') {
      return send(res, 200, { ok: true, service: 'year-stock-backend', free_per_day: FREE_PER_DAY });
    }

    // ----- POST /auth/register -----
    if (path === '/auth/register' && req.method === 'POST') {
      const email = String(body.email || '').trim().toLowerCase();
      const name = String(body.name || '').trim();
      const password = String(body.password || '');
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return send(res, 400, { error: 'Give a valid email.' });
      if (password.length < 6) return send(res, 400, { error: 'Password must be at least 6 characters.' });
      if (await getUserByEmail(email)) return send(res, 409, { error: 'An account with this email already exists.' });
      const rows = await sb('users', { method: 'POST', body: { email, name, password_hash: hashPassword(password), status: 'active' } });
      const user = Array.isArray(rows) ? rows[0] : rows;
      return send(res, 201, { token: signToken(user), user: { id: user.id, email: user.email, name: user.name } });
    }

    // ----- POST /auth/login -----
    if (path === '/auth/login' && req.method === 'POST') {
      const email = String(body.email || '').trim().toLowerCase();
      const user = await getUserByEmail(email);
      if (!user || !checkPassword(String(body.password || ''), user.password_hash)) {
        return send(res, 401, { error: 'Email or password is wrong.' });
      }
      if (user.status === 'restricted') return send(res, 403, { error: 'This account is restricted. Contact the admin.' });
      return send(res, 200, { token: signToken(user), user: { id: user.id, email: user.email, name: user.name } });
    }

    // ----- POST /subscriptions/request (logged-in user) -----
    if (path === '/subscriptions/request' && req.method === 'POST') {
      const me = auth(req);
      if (!me) return send(res, 401, { error: 'Login required.' });
      const plan = body.plan === 'yearly' ? 'yearly' : 'monthly';
      const rows = await sb('subscriptions', {
        method: 'POST',
        body: { user_id: me.sub, status: 'pending', plan, amount_bdt: PLANS[plan].amount, payment_ref: String(body.payment_ref || '').trim() || null },
      });
      const sub = Array.isArray(rows) ? rows[0] : rows;
      return send(res, 201, { subscription: sub });
    }

    // ----- GET /license/validate -----
    if (path === '/license/validate' && req.method === 'GET') {
      const me = auth(req);
      let user = null;
      if (me) user = await getUserById(me.sub);
      else if (url.searchParams.get('email') && url.searchParams.get('key')) {
        user = await getUserByEmail(url.searchParams.get('email'));
        if (!user) return send(res, 200, { valid: false, reason: 'no_user' });
        const keys = await sb('license_keys', { params: { user_id: eq(user.id), key: eq(url.searchParams.get('key')), select: 'id,plan,expires_at,status' } });
        const k = Array.isArray(keys) ? keys[0] : null;
        if (!k || k.status !== 'active' || new Date(k.expires_at) <= new Date()) {
          return send(res, 200, { valid: false, reason: 'bad_or_expired_key', free_remaining: 0 });
        }
        if (user.status === 'restricted') return send(res, 200, { valid: false, reason: 'restricted', free_remaining: 0 });
        return send(res, 200, { valid: true, plan: k.plan, expires_at: k.expires_at, days_left: Math.ceil((new Date(k.expires_at) - Date.now()) / 86400000), free_remaining: FREE_PER_DAY });
      } else return send(res, 401, { error: 'Login or email + key required.' });
      if (!user) return send(res, 200, { valid: false, reason: 'no_user' });
      if (user.status === 'restricted') return send(res, 200, { valid: false, reason: 'restricted', free_remaining: 0 });
      const lic = await validLicence(user.id);
      if (!lic) {
        const used = await freeUsedToday(user.id);
        return send(res, 200, { valid: false, reason: 'no_licence', plan: null, free_remaining: Math.max(0, FREE_PER_DAY - used) });
      }
      return send(res, 200, { valid: true, plan: lic.plan, expires_at: lic.expires_at, days_left: Math.ceil((new Date(lic.expires_at) - Date.now()) / 86400000), free_remaining: FREE_PER_DAY });
    }

    // ----- POST /usage/log (extension records one generation) -----
    if (path === '/usage/log' && req.method === 'POST') {
      const me = auth(req);
      if (!me) return send(res, 401, { error: 'Login required.' });
      const user = await getUserById(me.sub);
      if (!user || user.status === 'restricted') return send(res, 403, { error: 'Restricted accounts cannot generate.' });
      const lic = await validLicence(user.id);
      if (!lic) {
        const used = await freeUsedToday(user.id);
        if (used >= FREE_PER_DAY) return send(res, 402, { error: 'Free limit reached for today (5). Buy Monthly ৳50 or Yearly ৳500.', free_remaining: 0 });
      }
      await sb('usage_logs', { method: 'POST', body: { user_id: user.id, action: String(body.action || 'metadata_generate'), details: body.details || {} } });
      const usedAfter = lic ? null : await freeUsedToday(user.id);
      return send(res, 201, { ok: true, free_remaining: lic ? FREE_PER_DAY : Math.max(0, FREE_PER_DAY - usedAfter) });
    }

    // ----- GET /settings/payment-numbers (public) -----
    if (path === '/settings/payment-numbers' && req.method === 'GET') {
      const rows = await sb('settings', { params: { key: 'in.(bkash_number,nagad_number)', select: 'key,value' } });
      const out = { bkash_number: '', nagad_number: '' };
      for (const r of rows || []) if (r.key in out) out[r.key] = r.value || '';
      return send(res, 200, out);
    }

    // ----- admin endpoints -----
    if (path === '/admin/approve' && req.method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const subRows = await sb('subscriptions', { params: { id: eq(String(body.subscription_id || '')), select: 'id,user_id,status,plan' } });
      const sub = Array.isArray(subRows) ? subRows[0] : null;
      if (!sub) return send(res, 404, { error: 'Subscription request not found.' });
      if (sub.status !== 'pending') return send(res, 400, { error: `This request is already ${sub.status}.` });
      const plan = body.plan === 'yearly' ? 'yearly' : (body.plan === 'monthly' ? 'monthly' : sub.plan);
      const startedAt = new Date();
      const endsAt = new Date(startedAt.getTime() + PLANS[plan].days * 86400000);
      await sb(`subscriptions?id=${eq(sub.id)}`, { method: 'PATCH', body: { status: 'active', plan, amount_bdt: PLANS[plan].amount, started_at: startedAt.toISOString(), ends_at: endsAt.toISOString() } });
      const key = await issueLicence(sub.user_id, plan, startedAt);
      return send(res, 200, { ok: true, licence_key: key.key, plan, expires_at: key.expires_at });
    }
    if (path === '/admin/restrict' && req.method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const userId = String(body.user_id || '');
      const restricted = body.restricted !== false;
      const user = await getUserById(userId);
      if (!user) return send(res, 404, { error: 'User not found.' });
      await sb(`users?id=${eq(userId)}`, { method: 'PATCH', body: { status: restricted ? 'restricted' : 'active' } });
      if (restricted) await revokeActiveKeys(userId); // old key stays revoked on unrestrict
      return send(res, 200, { ok: true, user_id: userId, status: restricted ? 'restricted' : 'active' });
    }
    if (path === '/admin/grant' && req.method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const userId = String(body.user_id || '');
      const user = await getUserById(userId);
      if (!user) return send(res, 404, { error: 'User not found.' });
      const plan = body.plan === 'yearly' ? 'yearly' : 'monthly';
      const startedAt = new Date();
      const endsAt = new Date(startedAt.getTime() + PLANS[plan].days * 86400000);
      await sb('subscriptions', { method: 'POST', body: { user_id: userId, status: 'active', plan, amount_bdt: PLANS[plan].amount, payment_ref: 'ADMIN_GRANT', started_at: startedAt.toISOString(), ends_at: endsAt.toISOString() } });
      const key = await issueLicence(userId, plan, startedAt);
      return send(res, 200, { ok: true, licence_key: key.key, plan, expires_at: key.expires_at });
    }
    if (path === '/admin/users' && req.method === 'GET') {
      if (!requireAdmin(req, res)) return;
      const users = await sb('users', { params: { select: 'id,email,name,status,created_at', order: 'created_at.desc', limit: 100 } });
      const out = [];
      for (const u of users || []) {
        const lic = await validLicence(u.id);
        const subs = await sb('subscriptions', { params: { user_id: eq(u.id), select: 'id,status,plan,amount_bdt,ends_at,created_at', order: 'created_at.desc', limit: 1 } });
        const used = lic ? null : await freeUsedToday(u.id);
        out.push({ ...u, licence: lic ? { plan: lic.plan, expires_at: lic.expires_at } : null, latest_subscription: Array.isArray(subs) ? subs[0] || null : null, free_used_today: used });
      }
      return send(res, 200, { users: out });
    }
    if (path === '/admin/settings' && req.method === 'POST') {
      if (!requireAdmin(req, res)) return;
      for (const key of ['bkash_number', 'nagad_number']) {
        if (body[key] === undefined) continue;
        const value = String(body[key] || '').trim();
        const existing = await sb('settings', { params: { key: eq(key), select: 'key' } });
        if (existing && existing.length) await sb(`settings?key=${eq(key)}`, { method: 'PATCH', body: { value } });
        else await sb('settings', { method: 'POST', body: { key, value } });
      }
      return send(res, 200, { ok: true });
    }

    return send(res, 404, { error: 'Unknown endpoint.' });
  } catch (e) {
    console.error(e);
    return send(res, e.status || 500, { error: e.message || 'Server error.' });
  }
};

const server = createServer(handleRequest);
export default handleRequest;

// Vercel runs this as a serverless function (VERCEL=1) — do not listen there.
// Local / VPS run: node server.mjs listens on $PORT.
if (!process.env.VERCEL) {
  server.listen(PORT, () => console.log(`Year Stock backend listening on :${PORT}`));
}
