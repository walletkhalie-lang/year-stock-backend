// Year Stock — small live backend (Node.js, MongoDB)
// Connects the Year Media Downloader v1.1.0 extension to the live MongoDB
// database (Atlas, database "year-stock").
//
// Rewritten 1 Dec 2026 from the Supabase version (kept as
// server-supabase.mjs). Same API, same responses — only the database
// changed: Supabase PostgREST -> official `mongodb` driver.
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
// Run:  MONGODB_URI=mongodb+srv://... ADMIN_EMAIL=... SESSION_SECRET=...
//       node server.mjs
// Node 18+ (uses the `mongodb` driver + built-in crypto only).
//
// SECURITY — read before deploying:
//  - MONGODB_URI is server-only. Never put it in the extension, never
//    commit it, never send it in chat. The extension talks ONLY to this
//    backend, never directly to MongoDB.
//  - Passwords are hashed with crypto.scrypt (salted). DATABASE.md says
//    bcrypt or Supabase Auth; scrypt is the built-in equivalent — same
//    `password_hash` field, same rule: never store plain passwords.
//  - Admin is decided by ADMIN_EMAIL (env): a logged-in user whose email
//    matches ADMIN_EMAIL gets admin rights. The admin must first register
//    that email via POST /auth/register. There is no admin flag/role
//    field, so no schema change was needed.
//  - CORS allows chrome-extension:// origins (the extension) plus the
//    website origin set in WEBSITE_ORIGIN. Lock ALLOWED_ORIGINS down
//    to the real extension id + website before going public.

import { createServer } from 'node:http';
import { randomBytes, scryptSync, timingSafeEqual, createHmac } from 'node:crypto';
import { MongoClient, ObjectId } from 'mongodb';

const PORT = Number(process.env.PORT || 3000);
const MONGODB_URI = process.env.MONGODB_URI || '';
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const WEBSITE_ORIGIN = (process.env.WEBSITE_ORIGIN || '').trim();
const FREE_PER_DAY = 5;
const DB_NAME = 'year-stock';

const PLANS = {
  monthly: { days: 30, amount: 50 },
  yearly: { days: 365, amount: 500 },
};

if (!MONGODB_URI) {
  console.error('Missing env: MONGODB_URI is not set. Database calls will fail until it is set; /health still works.');
}
if (!SESSION_SECRET) {
  console.error('Missing env: SESSION_SECRET is required to sign login tokens.');
  if (!process.env.VERCEL) process.exit(1);
}
if (!ADMIN_EMAIL) console.warn('Warning: ADMIN_EMAIL is not set — nobody can use the admin endpoints.');

// ---------- MongoDB connection (cached, reused across requests) ----------
// Vercel serverless reuses warm containers, so the client lives on
// globalThis and is NOT reconnected on every invocation.
if (!globalThis.__ysMongo) globalThis.__ysMongo = { client: null, db: null };

async function getDb() {
  if (!MONGODB_URI) {
    const err = new Error('Database not configured: MONGODB_URI is missing.');
    err.status = 500;
    throw err;
  }
  if (globalThis.__ysMongo.db) return globalThis.__ysMongo.db;
  if (!globalThis.__ysMongo.client) {
    globalThis.__ysMongo.client = new MongoClient(MONGODB_URI);
    await globalThis.__ysMongo.client.connect();
  }
  const db = globalThis.__ysMongo.client.db(DB_NAME);
  globalThis.__ysMongo.db = db;
  // Indexes (best effort, idempotent): unique email, unique licence key.
  await db.collection('users').createIndex({ email: 1 }, { unique: true }).catch(() => {});
  await db.collection('license_keys').createIndex({ key: 1 }, { unique: true }).catch(() => {});
  await db.collection('subscriptions').createIndex({ user_id: 1, created_at: -1 }).catch(() => {});
  await db.collection('usage_logs').createIndex({ user_id: 1, action: 1, created_at: 1 }).catch(() => {});
  return db;
}
async function col(name) {
  const db = await getDb();
  return db.collection(name);
}

// ---------- Mongo document -> API shape ----------
// Supabase returned `id` (uuid) and ISO date strings. Mongo stores
// `_id` (ObjectId) and Date objects, so responses are mapped to the
// same shape the extension already expects.
function iso(d) {
  return d == null ? null : new Date(d).toISOString();
}
function pubUser(u) {
  if (!u) return null;
  return { id: String(u._id), email: u.email, name: u.name, status: u.status, created_at: iso(u.created_at) };
}
function pubSub(s) {
  if (!s) return null;
  return {
    id: String(s._id), user_id: s.user_id, status: s.status, plan: s.plan,
    amount_bdt: s.amount_bdt, payment_ref: s.payment_ref ?? null,
    started_at: iso(s.started_at), ends_at: iso(s.ends_at), created_at: iso(s.created_at),
  };
}
function pubKey(k) {
  if (!k) return null;
  return {
    id: String(k._id), user_id: k.user_id, key: k.key, plan: k.plan,
    expires_at: iso(k.expires_at), status: k.status, created_at: iso(k.created_at),
  };
}
function toObjectId(id) {
  try { return new ObjectId(String(id)); } catch { return null; }
}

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
  // A Dhaka day starts 18:00 UTC the day before.
  const start = new Date(`${today}T00:00:00+06:00`);
  const end = new Date(start.getTime() + 86400000);
  const logs = await col('usage_logs');
  return logs.countDocuments({
    user_id: String(userId), action: 'metadata_generate',
    created_at: { $gte: start, $lt: end },
  });
}
async function validLicence(userId) {
  const keys = await col('license_keys');
  const k = await keys.findOne(
    { user_id: String(userId), status: 'active', expires_at: { $gt: new Date() } },
    { sort: { expires_at: -1 } },
  );
  return k || null;
}
async function getUserByEmail(email) {
  const users = await col('users');
  return users.findOne({ email: String(email).toLowerCase() });
}
async function getUserById(id) {
  const oid = toObjectId(id);
  if (!oid) return null;
  const users = await col('users');
  return users.findOne({ _id: oid });
}
async function revokeActiveKeys(userId) {
  const keys = await col('license_keys');
  await keys.updateMany(
    { user_id: String(userId), status: 'active' },
    { $set: { status: 'revoked' } },
  );
}
async function issueLicence(userId, plan, startedAt) {
  const days = PLANS[plan].days;
  const expiresAt = new Date(startedAt.getTime() + days * 86400000);
  await revokeActiveKeys(userId); // one active key per user at a time
  const keys = await col('license_keys');
  const doc = {
    user_id: String(userId), key: generateKey(expiresAt), plan,
    expires_at: expiresAt, status: 'active', created_at: new Date(),
  };
  const res = await keys.insertOne(doc);
  return { ...doc, _id: res.insertedId };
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
  // Vercel builds the root server.mjs as the sole function and the
  // rewrite hands it req.url = /api/index.mjs?path=<route>, so the
  // original route comes from ?path= when present. (api/index.mjs does
  // the same restore when IT runs, so this works either way.)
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
      const users = await col('users');
      const doc = { email, name, password_hash: hashPassword(password), status: 'active', created_at: new Date() };
      const result = await users.insertOne(doc);
      const user = { id: String(result.insertedId), email, name };
      return send(res, 201, { token: signToken(user), user });
    }

    // ----- POST /auth/login -----
    if (path === '/auth/login' && req.method === 'POST') {
      const email = String(body.email || '').trim().toLowerCase();
      const user = await getUserByEmail(email);
      if (!user || !checkPassword(String(body.password || ''), user.password_hash)) {
        return send(res, 401, { error: 'Email or password is wrong.' });
      }
      if (user.status === 'restricted') return send(res, 403, { error: 'This account is restricted. Contact the admin.' });
      return send(res, 200, { token: signToken(pubUser(user)), user: { id: String(user._id), email: user.email, name: user.name } });
    }

    // ----- POST /subscriptions/request (logged-in user) -----
    if (path === '/subscriptions/request' && req.method === 'POST') {
      const me = auth(req);
      if (!me) return send(res, 401, { error: 'Login required.' });
      const plan = body.plan === 'yearly' ? 'yearly' : 'monthly';
      const subs = await col('subscriptions');
      const doc = {
        user_id: me.sub, status: 'pending', plan, amount_bdt: PLANS[plan].amount,
        payment_ref: String(body.payment_ref || '').trim() || null,
        started_at: null, ends_at: null, created_at: new Date(),
      };
      const result = await subs.insertOne(doc);
      return send(res, 201, { subscription: pubSub({ ...doc, _id: result.insertedId }) });
    }

    // ----- GET /license/validate -----
    if (path === '/license/validate' && req.method === 'GET') {
      const me = auth(req);
      let user = null;
      if (me) user = await getUserById(me.sub);
      else if (url.searchParams.get('email') && url.searchParams.get('key')) {
        user = await getUserByEmail(url.searchParams.get('email'));
        if (!user) return send(res, 200, { valid: false, reason: 'no_user' });
        const keys = await col('license_keys');
        const k = await keys.findOne({ user_id: String(user._id), key: url.searchParams.get('key') });
        if (!k || k.status !== 'active' || new Date(k.expires_at) <= new Date()) {
          return send(res, 200, { valid: false, reason: 'bad_or_expired_key', free_remaining: 0 });
        }
        if (user.status === 'restricted') return send(res, 200, { valid: false, reason: 'restricted', free_remaining: 0 });
        return send(res, 200, { valid: true, plan: k.plan, expires_at: iso(k.expires_at), days_left: Math.ceil((new Date(k.expires_at) - Date.now()) / 86400000), free_remaining: FREE_PER_DAY });
      } else return send(res, 401, { error: 'Login or email + key required.' });
      if (!user) return send(res, 200, { valid: false, reason: 'no_user' });
      if (user.status === 'restricted') return send(res, 200, { valid: false, reason: 'restricted', free_remaining: 0 });
      const lic = await validLicence(String(user._id));
      if (!lic) {
        const used = await freeUsedToday(String(user._id));
        return send(res, 200, { valid: false, reason: 'no_licence', plan: null, free_remaining: Math.max(0, FREE_PER_DAY - used) });
      }
      return send(res, 200, { valid: true, plan: lic.plan, expires_at: iso(lic.expires_at), days_left: Math.ceil((new Date(lic.expires_at) - Date.now()) / 86400000), free_remaining: FREE_PER_DAY });
    }

    // ----- POST /usage/log (extension records one generation) -----
    if (path === '/usage/log' && req.method === 'POST') {
      const me = auth(req);
      if (!me) return send(res, 401, { error: 'Login required.' });
      const user = await getUserById(me.sub);
      if (!user || user.status === 'restricted') return send(res, 403, { error: 'Restricted accounts cannot generate.' });
      const userId = String(user._id);
      const lic = await validLicence(userId);
      if (!lic) {
        const used = await freeUsedToday(userId);
        if (used >= FREE_PER_DAY) return send(res, 402, { error: 'Free limit reached for today (5). Buy Monthly ৳50 or Yearly ৳500.', free_remaining: 0 });
      }
      const logs = await col('usage_logs');
      await logs.insertOne({ user_id: userId, action: String(body.action || 'metadata_generate'), details: body.details || {}, created_at: new Date() });
      const usedAfter = lic ? null : await freeUsedToday(userId);
      return send(res, 201, { ok: true, free_remaining: lic ? FREE_PER_DAY : Math.max(0, FREE_PER_DAY - usedAfter) });
    }

    // ----- GET /settings/payment-numbers (public) -----
    if (path === '/settings/payment-numbers' && req.method === 'GET') {
      const settings = await col('settings');
      const rows = await settings.find({ _id: { $in: ['bkash_number', 'nagad_number'] } }).toArray();
      const out = { bkash_number: '', nagad_number: '' };
      for (const r of rows || []) if (r._id in out) out[r._id] = r.value || '';
      return send(res, 200, out);
    }

    // ----- admin endpoints -----
    if (path === '/admin/approve' && req.method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const subs = await col('subscriptions');
      const oid = toObjectId(String(body.subscription_id || ''));
      const sub = oid ? await subs.findOne({ _id: oid }) : null;
      if (!sub) return send(res, 404, { error: 'Subscription request not found.' });
      if (sub.status !== 'pending') return send(res, 400, { error: `This request is already ${sub.status}.` });
      const plan = body.plan === 'yearly' ? 'yearly' : (body.plan === 'monthly' ? 'monthly' : sub.plan);
      const startedAt = new Date();
      const endsAt = new Date(startedAt.getTime() + PLANS[plan].days * 86400000);
      await subs.updateOne(
        { _id: sub._id },
        { $set: { status: 'active', plan, amount_bdt: PLANS[plan].amount, started_at: startedAt, ends_at: endsAt } },
      );
      const key = await issueLicence(sub.user_id, plan, startedAt);
      return send(res, 200, { ok: true, licence_key: key.key, plan, expires_at: iso(key.expires_at) });
    }
    if (path === '/admin/restrict' && req.method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const userId = String(body.user_id || '');
      const restricted = body.restricted !== false;
      const user = await getUserById(userId);
      if (!user) return send(res, 404, { error: 'User not found.' });
      const users = await col('users');
      await users.updateOne({ _id: user._id }, { $set: { status: restricted ? 'restricted' : 'active' } });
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
      const subs = await col('subscriptions');
      await subs.insertOne({
        user_id: userId, status: 'active', plan, amount_bdt: PLANS[plan].amount,
        payment_ref: 'ADMIN_GRANT', started_at: startedAt, ends_at: endsAt, created_at: new Date(),
      });
      const key = await issueLicence(userId, plan, startedAt);
      return send(res, 200, { ok: true, licence_key: key.key, plan, expires_at: iso(key.expires_at) });
    }
    if (path === '/admin/users' && req.method === 'GET') {
      if (!requireAdmin(req, res)) return;
      const users = await col('users');
      const all = await users.find({}).sort({ created_at: -1 }).limit(100).toArray();
      const subs = await col('subscriptions');
      const out = [];
      for (const u of all || []) {
        const userId = String(u._id);
        const lic = await validLicence(userId);
        const latest = await subs.findOne({ user_id: userId }, { sort: { created_at: -1 } });
        const used = lic ? null : await freeUsedToday(userId);
        out.push({
          ...pubUser(u),
          licence: lic ? { plan: lic.plan, expires_at: iso(lic.expires_at) } : null,
          latest_subscription: pubSub(latest),
          free_used_today: used,
        });
      }
      return send(res, 200, { users: out });
    }
    if (path === '/admin/settings' && req.method === 'POST') {
      if (!requireAdmin(req, res)) return;
      const settings = await col('settings');
      for (const key of ['bkash_number', 'nagad_number']) {
        if (body[key] === undefined) continue;
        const value = String(body[key] || '').trim();
        await settings.updateOne(
          { _id: key },
          { $set: { value, updated_at: new Date() } },
          { upsert: true },
        );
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
