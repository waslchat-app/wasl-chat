// index.js — the server. It is deliberately "dumb": it authenticates users,
// routes ciphertext, stores ciphertext, and never holds a key that can open
// anything a person typed.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { openDatabase, now, nextSeq } from './db.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = process.env.CHAT_DATA_DIR || path.join(ROOT, 'data');
const DATABASE_URL = process.env.DATABASE_URL || '';
const PORT = Number(process.env.PORT || 4173);
const HOST = process.env.HOST || '0.0.0.0';

const db = await openDatabase({ dataDir: DATA_DIR, databaseUrl: DATABASE_URL });

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

const id = (prefix) => prefix + '_' + crypto.randomBytes(12).toString('hex');
const token = () => crypto.randomBytes(32).toString('hex');
const b64 = (buf) => (buf ? Buffer.from(buf).toString('base64') : null);

const APP_NAME = 'DARK';
const APP_VERSION = 'dark-1.0.0';
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;   // a session lasts 30 days
const SESSION_REFRESH_MS = 24 * 60 * 60 * 1000;    // then it slides forward on use
const OWNER_NAME = 'admin1';                        // the display name that claims ownership

/* ------------------------------------------------------------------ */
/* small validation + rate limiting helpers                            */
/* ------------------------------------------------------------------ */

const EMAIL_RX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const isEmail = (v) => typeof v === 'string' && v.length <= 254 && EMAIL_RX.test(v);
const normEmail = (v) => String(v || '').trim().toLowerCase();
const normName = (v) => String(v || '').trim().replace(/\s+/g, ' ');

// One bucket per (route, ip). Small in-memory limiter: the free instance runs a
// single process, so memory is the right place for it and it costs nothing.
const buckets = new Map();
function rateLimit(key, limit, windowMs) {
  const t = Date.now();
  let b = buckets.get(key);
  if (!b || b.reset <= t) { b = { n: 0, reset: t + windowMs }; buckets.set(key, b); }
  b.n += 1;
  return { ok: b.n <= limit, retryAfter: Math.max(1, Math.ceil((b.reset - t) / 1000)) };
}
setInterval(() => {
  const t = Date.now();
  for (const [k, b] of buckets) if (b.reset <= t) buckets.delete(k);
}, 60000).unref();

function clientIp(req) {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return fwd || req.socket.remoteAddress || 'unknown';
}

/* ------------------------------------------------------------------ */
/* app settings + owner claim (stored, never hard-coded)               */
/* ------------------------------------------------------------------ */

const SETTING_DEFAULTS = {
  registration_open: '1',
  announcement: '',
  max_file_mb: '8',
};

async function getSettings() {
  const rows = await db.prepare('SELECT key, value FROM app_settings').all();
  const out = { ...SETTING_DEFAULTS };
  for (const r of rows) if (r.key in SETTING_DEFAULTS) out[r.key] = r.value;
  return {
    registrationOpen: out.registration_open === '1',
    announcement: out.announcement || '',
    maxFileMb: Math.max(1, Math.min(25, Number(out.max_file_mb) || 8)),
  };
}

async function setSetting(key, value) {
  const row = await db.prepare('SELECT key FROM app_settings WHERE key = ?').get(key);
  if (row) await db.prepare('UPDATE app_settings SET value = ? WHERE key = ?').run(String(value), key);
  else await db.prepare('INSERT INTO app_settings (key, value) VALUES (?, ?)').run(key, String(value));
}

/** The owner slot is claimed once, atomically, and never released. */
async function ownerId() {
  const row = await db.prepare('SELECT value FROM app_settings WHERE key = ?').get('owner_id');
  return row && row.value ? row.value : null;
}

async function claimOwnerSlot(uid) {
  // INSERT .. ON CONFLICT DO NOTHING makes this safe under a race: exactly one
  // caller gets its row written, every other caller reads someone else's id.
  await db
    .prepare('INSERT INTO app_settings (key, value) VALUES (?, ?) ON CONFLICT DO NOTHING')
    .run('owner_id', uid);
  return (await ownerId()) === uid;
}

/** Server-side assignment of the owner slot (never reachable from signup). */
async function setOwnerSlot(uid) {
  const cur = await ownerId();
  if (cur) await db.prepare('UPDATE app_settings SET value = ? WHERE key = ?').run(uid, 'owner_id');
  else await db.prepare('INSERT INTO app_settings (key, value) VALUES (?, ?)').run('owner_id', uid);
}

/**
 * Ownership recovery: the account whose email matches OWNER_EMAIL is the owner.
 * It is applied on any authenticated request, so a fresh login is enough to
 * restore the role even if the database lost it.
 */
async function syncOwnerFromEnv(user) {
  const want = (process.env.OWNER_EMAIL || '').trim().toLowerCase();
  if (!want || !user || !user.email) return user;
  if (String(user.email).toLowerCase() !== want) return user;
  if ((user.role || 'user') === 'owner') return user;
  await db.prepare("UPDATE users SET role = 'owner' WHERE id = ?").run(user.id);
  await setOwnerSlot(user.id);
  user.role = 'owner';
  return user;
}

async function logAdmin(actorId, action, target, detail) {
  await db
    .prepare('INSERT INTO admin_log (id, actor_id, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(id('al'), actorId, action, target || null, detail ? JSON.stringify(detail) : null, now());
}

const isOnline = (uid) => streams.has(uid);

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function json(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(data),
    'cache-control': 'no-store',
  });
  res.end(data);
}

function readBody(req, limit = 40 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readJson(req) {
  const raw = await readBody(req);
  if (!raw.length) return {};
  return JSON.parse(raw.toString('utf8'));
}

/* ------------------------------------------------------------------ */
/* SSE hub                                                             */
/* ------------------------------------------------------------------ */

const streams = new Map(); // userId -> Set<res>

function push(userId, event) {
  const set = streams.get(userId);
  if (!set) return;
  const frame = `data: ${JSON.stringify(event)}\n\n`;
  for (const res of set) res.write(frame);
}

async function convMembers(convId) {
  const rows = await db.prepare('SELECT user_id FROM conversation_members WHERE conv_id = ?').all(convId);
  return rows.map((r) => r.user_id);
}

async function pushConv(convId, event, exceptUserId) {
  for (const uid of await convMembers(convId)) {
    if (uid !== exceptUserId) push(uid, event);
  }
}

/* ------------------------------------------------------------------ */
/* serialisation                                                       */
/* ------------------------------------------------------------------ */

function publicUser(row) {
  // Self view: includes the account email. Never sent to other members.
  return {
    id: row.id,
    email: row.email || null,
    displayName: row.display_name,
    identityPub: row.identity_pub,
    signPub: row.sign_pub,
    role: row.role || 'user',
    avatarColor: row.avatar_color || null,
    createdAt: Number(row.created_at),
    lastSeenAt: Number(row.last_seen_at || 0),
    online: isOnline(row.id),
  };
}

function directoryUser(row) {
  // What everyone else may see: no email, no role, no account state.
  return {
    id: row.id,
    displayName: row.display_name,
    identityPub: row.identity_pub,
    signPub: row.sign_pub,
    avatarColor: row.avatar_color || null,
    lastSeenAt: Number(row.last_seen_at || 0),
    online: isOnline(row.id),
  };
}

function serializeMessage(row) {
  const deleted = Number(row.deleted_at || 0) > 0;
  return {
    id: row.id,
    convId: row.conv_id,
    senderId: row.sender_id,
    kind: row.kind,
    header: deleted ? null : JSON.parse(row.header),
    iv: deleted ? null : row.iv,
    ct: deleted ? null : b64(row.ct),
    sig: deleted ? null : row.sig,
    createdAt: Number(row.created_at),
    expiresAt: row.expires_at ? Number(row.expires_at) : null,
    deleted,
    deletedAt: deleted ? Number(row.deleted_at) : null,
    deletedBy: deleted ? row.deleted_by : null,
  };
}

/* per-user, per-conversation state: cleared / archived / pinned / muted */
async function convState(convId, userId) {
  const row = await db.prepare('SELECT * FROM conv_state WHERE conv_id = ? AND user_id = ?').get(convId, userId);
  return row || {
    conv_id: convId, user_id: userId, cleared_at: 0, archived: 0, pinned: 0, muted_until: 0, wallpaper: null,
  };
}

async function saveConvState(convId, userId, next) {
  await db.prepare(
    `INSERT INTO conv_state (conv_id, user_id, cleared_at, archived, pinned, muted_until, wallpaper)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT (conv_id, user_id) DO UPDATE SET
       cleared_at = excluded.cleared_at, archived = excluded.archived, pinned = excluded.pinned,
       muted_until = excluded.muted_until, wallpaper = excluded.wallpaper`,
  ).run(convId, userId, Number(next.cleared_at || 0), Number(next.archived || 0), Number(next.pinned || 0), Number(next.muted_until || 0), next.wallpaper || null);
}

async function conversationView(convId, viewerId) {
  const conv = await db.prepare('SELECT * FROM conversations WHERE id = ?').get(convId);
  if (!conv) return null;
  const members = await db
    .prepare(
      `SELECT u.id, u.email, u.display_name, u.identity_pub, u.sign_pub, u.avatar_color, u.last_seen_at, m.last_read_at, m.role
         FROM conversation_members m JOIN users u ON u.id = m.user_id
        WHERE m.conv_id = ?`,
    )
    .all(convId);
  const mine = members.find((m) => m.id === viewerId);
  const st = await convState(convId, viewerId);
  const cleared = Number(st.cleared_at || 0);
  const notHidden = `NOT EXISTS (SELECT 1 FROM message_deletions d WHERE d.message_id = m.id AND d.user_id = ?)`;
  const last = await db
    .prepare(
      `SELECT m.* FROM messages m WHERE m.conv_id = ? AND m.burned = 0 AND m.created_at > ? AND ${notHidden}
        ORDER BY m.seq DESC LIMIT 1`,
    )
    .get(convId, cleared, viewerId);
  const unread = await db
    .prepare(
      `SELECT COUNT(*) AS n FROM messages m WHERE m.conv_id = ? AND m.sender_id != ? AND m.created_at > ? AND ${notHidden}`,
    )
    .get(convId, viewerId, Math.max(Number((mine && mine.last_read_at) || 0), cleared), viewerId);
  return {
    id: conv.id,
    type: conv.type,
    name: conv.name,
    epoch: Number(conv.epoch),
    createdAt: Number(conv.created_at),
    members: members.map((m) => ({
      id: m.id,
      displayName: m.display_name,
      identityPub: m.identity_pub,
      signPub: m.sign_pub,
      avatarColor: m.avatar_color || null,
      lastSeenAt: Number(m.last_seen_at || 0),
      online: isOnline(m.id),
      role: m.role || 'member',
    })),
    myRole: (mine && mine.role) || 'member',
    lastMessageAt: last ? Number(last.created_at) : Number(conv.created_at),
    lastMessage: last
      ? {
        id: last.id,
        senderId: last.sender_id,
        kind: last.kind,
        createdAt: Number(last.created_at),
        deleted: Number(last.deleted_at || 0) > 0,
      }
      : null,
    unread: Number(unread.n),
    archived: Number(st.archived || 0) === 1,
    pinned: Number(st.pinned || 0) === 1,
    mutedUntil: Number(st.muted_until || 0),
    wallpaper: st.wallpaper || null,
    clearedAt: cleared,
  };
}

/* ------------------------------------------------------------------ */
/* auth                                                                */
/* ------------------------------------------------------------------ */

async function authUser(req, url) {
  let t = null;
  const header = req.headers.authorization;
  if (header && header.startsWith('Bearer ')) t = header.slice(7);
  else if (url && url.searchParams.get('token')) t = url.searchParams.get('token');
  if (!t) return null;
  const session = await db.prepare('SELECT * FROM sessions WHERE token = ?').get(t);
  if (!session) return null;
  const exp = Number(session.expires_at || 0);
  if (exp && exp <= now()) {
    await db.prepare('DELETE FROM sessions WHERE token = ?').run(t);
    return null;
  }
  const user = await db.prepare('SELECT * FROM users WHERE id = ?').get(session.user_id);
  if (!user) return null;
  if (Number(user.banned || 0) === 1) {
    await db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
    return { ...user, _banned: true };
  }
  // Presence and the sliding session are written at most once a minute per
  // user, so a chatty client does not turn every poll into a database write.
  if (now() - Number(user.last_seen_at || 0) > 60000) {
    await db.prepare('UPDATE users SET last_seen_at = ? WHERE id = ?').run(now(), user.id);
  }
  if (!exp || exp - now() < SESSION_TTL_MS - SESSION_REFRESH_MS) {
    await db.prepare('UPDATE sessions SET expires_at = ? WHERE token = ?').run(now() + SESSION_TTL_MS, t);
  }
  await syncOwnerFromEnv(user);
  return user;
}

async function requireUser(req, res, url) {
  const user = await authUser(req, url);
  if (!user) { json(res, 401, { error: 'unauthorized' }); return null; }
  if (user._banned) { json(res, 403, { error: 'الحساب موقوف' }); return null; }
  return user;
}

async function memberRole(convId, userId) {
  const row = await db.prepare('SELECT role FROM conversation_members WHERE conv_id = ? AND user_id = ?').get(convId, userId);
  return row ? (row.role || 'member') : null;
}

async function requireGroupAdmin(res, convId, user) {
  if ((await memberRole(convId, user.id)) !== 'admin') {
    json(res, 403, { error: 'ده للمشرفين بس' });
    return false;
  }
  return true;
}

async function requireOwner(req, res, url) {
  const user = await requireUser(req, res, url);
  if (!user) return null;
  if ((user.role || 'user') !== 'owner') { json(res, 403, { error: 'ده للمالك بس' }); return null; }
  return user;
}

/* ------------------------------------------------------------------ */
/* static files                                                        */
/* ------------------------------------------------------------------ */

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8',
};

function serveStatic(req, res, pathname) {
  const rel = pathname === '/' ? '/index.html' : pathname;
  const file = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!file.startsWith(PUBLIC_DIR)) { json(res, 403, { error: 'forbidden' }); return; }
  fs.readFile(file, (err, data) => {
    if (err) { json(res, 404, { error: 'not found' }); return; }
    res.writeHead(200, {
      'content-type': MIME[path.extname(file)] || 'application/octet-stream',
      'cache-control': 'no-store',
    });
    res.end(data);
  });
}

/* ------------------------------------------------------------------ */
/* routes                                                              */
/* ------------------------------------------------------------------ */

const routes = [];

function route(method, pattern, handler) {
  const keys = [];
  const rx = new RegExp(
    '^' + pattern.replace(/:[a-zA-Z]+/g, (m) => { keys.push(m.slice(1)); return '([^/]+)'; }) + '$',
  );
  routes.push({ method, rx, keys, handler });
}

route('POST', '/api/register', async (req, res) => {
  const rl = rateLimit('reg:' + clientIp(req), 20, 60 * 60 * 1000);
  if (!rl.ok) {
    res.setHeader('retry-after', String(rl.retryAfter));
    return json(res, 429, { error: 'محاولات كتير من الشبكة دي، جرب بعد شوية' });
  }
  const settings = await getSettings();
  if (!settings.registrationOpen) return json(res, 403, { error: 'التسجيل مقفول حاليًا' });
  const body = await readJson(req);
  const email = normEmail(body.email);
  const displayName = normName(body.displayName);
  const password = String(body.password || '');
  if (!isEmail(email)) return json(res, 400, { error: 'اكتب إيميل صحيح' });
  if (displayName.length < 2 || displayName.length > 40) return json(res, 400, { error: 'الاسم الظاهر لازم يكون من 2 لـ 40 حرف' });
  if (password.length < 6) return json(res, 400, { error: 'كلمة المرور قصيرة (6 أحرف على الأقل)' });
  if (!body.identityPub || !body.signPub) return json(res, 400, { error: 'مفاتيح التشفير مطلوبة' });
  if (await db.prepare('SELECT id FROM users WHERE email = ?').get(email)) {
    return json(res, 409, { error: 'الإيميل ده مسجل قبل كده' });
  }

  // Ownership is never granted by the public signup path. The name admin1 is
  // reserved for the owner account, so nobody can take it either.
  if (displayName.toLowerCase() === OWNER_NAME) return json(res, 409, { error: 'الاسم admin1 محجوز' });

  const uid = id('u');
  const owner = false;
  const salt = crypto.randomBytes(16).toString('hex');
  try {
    await db.prepare(
      `INSERT INTO users (id, username, email, display_name, pw_hash, pw_salt, identity_pub, sign_pub, role, banned, created_at, last_seen_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
    ).run(
      uid, email, email, displayName, hashPassword(password, salt), salt,
      body.identityPub, body.signPub, owner ? 'owner' : 'user', now(), now(),
    );
  } catch (e) {
    if (owner) await db.prepare('DELETE FROM app_settings WHERE key = ? AND value = ?').run('owner_id', uid);
    throw e;
  }
  const t = token();
  await db.prepare('INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .run(t, uid, now(), now() + SESSION_TTL_MS);
  const user = await db.prepare('SELECT * FROM users WHERE id = ?').get(uid);
  await syncOwnerFromEnv(user);
  json(res, 200, { token: t, user: publicUser(user), owner: (user.role || 'user') === 'owner' });
});

route('POST', '/api/login', async (req, res) => {
  const ip = clientIp(req);
  const rl = rateLimit('login:' + ip, 30, 10 * 60 * 1000);
  if (!rl.ok) {
    res.setHeader('retry-after', String(rl.retryAfter));
    return json(res, 429, { error: 'محاولات دخول كتير، استنى شوية وجرب تاني' });
  }
  const body = await readJson(req);
  const email = normEmail(body.email);
  const rlEmail = rateLimit('loginid:' + email, 10, 10 * 60 * 1000);
  if (!rlEmail.ok) return json(res, 429, { error: 'محاولات كتير على الإيميل ده، جرب بعد شوية' });
  let row = email ? await db.prepare('SELECT * FROM users WHERE email = ?').get(email) : null;
  // Accounts made before the email field existed can still sign in with the
  // handle they chose, so nobody gets locked out by the rename.
  if (!row && email && !email.includes('@')) {
    row = await db.prepare('SELECT * FROM users WHERE lower(username) = ?').get(email);
  }
  if (!row || hashPassword(String(body.password || ''), row.pw_salt) !== row.pw_hash) {
    return json(res, 401, { error: 'الإيميل أو كلمة المرور غلط' });
  }
  if (Number(row.banned || 0) === 1) return json(res, 403, { error: 'الحساب ده موقوف' });
  const t = token();
  await db.prepare('INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .run(t, row.id, now(), now() + SESSION_TTL_MS);
  await db.prepare('UPDATE users SET last_seen_at = ? WHERE id = ?').run(now(), row.id);
  await syncOwnerFromEnv(row);
  json(res, 200, { token: t, user: publicUser(row), owner: (row.role || 'user') === 'owner' });
});

route('POST', '/api/logout', async (req, res, url) => {
  const header = req.headers.authorization;
  const t = header && header.startsWith('Bearer ') ? header.slice(7) : url.searchParams.get('token');
  if (t) await db.prepare('DELETE FROM sessions WHERE token = ?').run(t);
  json(res, 200, { ok: true });
});

route('GET', '/api/config', async (req, res) => {
  const s = await getSettings();
  const claimed = await ownerId();
  json(res, 200, {
    appName: APP_NAME,
    registrationOpen: s.registrationOpen,
    announcement: s.announcement,
    maxFileMb: s.maxFileMb,
    ownerClaimed: !!claimed,
    maxUsers: 0,
  });
});

route('GET', '/api/me', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  json(res, 200, { user: publicUser(user), config: await getSettings(), appName: APP_NAME });
});

route('POST', '/api/me/profile', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const body = await readJson(req);
  const displayName = normName(body.displayName);
  if (displayName.length < 2 || displayName.length > 40) {
    return json(res, 400, { error: 'الاسم الظاهر لازم يكون من 2 لـ 40 حرف' });
  }
  // admin1 stays reserved for the owner account; renaming never grants the role.
  if (displayName.toLowerCase() === OWNER_NAME && (user.role || 'user') !== 'owner') {
    return json(res, 403, { error: 'الاسم admin1 محجوز' });
  }
  const color = /^#[0-9a-fA-F]{6}$/.test(String(body.avatarColor || '')) ? String(body.avatarColor) : null;
  await db.prepare('UPDATE users SET display_name = ?, avatar_color = ? WHERE id = ?')
    .run(displayName, color, user.id);
  const fresh = await db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
  json(res, 200, { user: publicUser(fresh) });
});

route('POST', '/api/me/email', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const body = await readJson(req);
  if (hashPassword(String(body.password || ''), user.pw_salt) !== user.pw_hash) {
    return json(res, 401, { error: 'كلمة المرور غلط' });
  }
  const email = normEmail(body.email);
  if (!isEmail(email)) return json(res, 400, { error: 'اكتب إيميل صحيح' });
  const taken = await db.prepare('SELECT id FROM users WHERE email = ? AND id != ?').get(email, user.id);
  if (taken) return json(res, 409, { error: 'الإيميل ده مسجل قبل كده' });
  await db.prepare('UPDATE users SET email = ? WHERE id = ?').run(email, user.id);
  const fresh = await db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
  json(res, 200, { user: publicUser(fresh) });
});

route('POST', '/api/me/password', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const body = await readJson(req);
  if (hashPassword(String(body.currentPassword || ''), user.pw_salt) !== user.pw_hash) {
    return json(res, 401, { error: 'كلمة المرور الحالية غلط' });
  }
  const next = String(body.newPassword || '');
  if (next.length < 6) return json(res, 400, { error: 'كلمة المرور الجديدة قصيرة (6 أحرف على الأقل)' });
  const salt = crypto.randomBytes(16).toString('hex');
  await db.prepare('UPDATE users SET pw_hash = ?, pw_salt = ? WHERE id = ?')
    .run(hashPassword(next, salt), salt, user.id);
  // Keep the current device signed in, drop every other session.
  const header = req.headers.authorization;
  const keep = header && header.startsWith('Bearer ') ? header.slice(7) : null;
  if (keep) await db.prepare('DELETE FROM sessions WHERE user_id = ? AND token != ?').run(user.id, keep);
  else await db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
  json(res, 200, { ok: true });
});

route('POST', '/api/identity', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const body = await readJson(req);
  if (!body.identityPub || !body.signPub) return json(res, 400, { error: 'المفاتيح مطلوبة' });
  await db.prepare('UPDATE users SET identity_pub = ?, sign_pub = ? WHERE id = ?').run(body.identityPub, body.signPub, user.id);
  json(res, 200, { ok: true });
});

route('GET', '/api/health', async (req, res) => {
  const row = await db.prepare('SELECT COUNT(*) AS users FROM users').get();
  json(res, 200, {
    ok: true,
    app: APP_NAME,
    version: APP_VERSION,
    users: Number(row.users),
    storage: db.kind,
    uptime: Math.round(process.uptime()),
  });
});

route('GET', '/api/users', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const rows = await db.prepare('SELECT * FROM users WHERE id != ? ORDER BY display_name').all(user.id);
  json(res, 200, { users: rows.map(directoryUser) });
});

route('GET', '/api/conversations', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const rows = await db
    .prepare(
      `SELECT c.id FROM conversations c JOIN conversation_members m ON m.conv_id = c.id
        WHERE m.user_id = ?`,
    )
    .all(user.id);
  const views = [];
  for (const r of rows) {
    const v = await conversationView(r.id, user.id);
    if (v) views.push(v);
  }
  views.sort((a, b) => (Number(b.pinned) - Number(a.pinned)) || (b.lastMessageAt - a.lastMessageAt));
  json(res, 200, { conversations: views });
});

route('POST', '/api/conversations/direct', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const body = await readJson(req);
  const peer = await db.prepare('SELECT * FROM users WHERE id = ?').get(String(body.peerId || ''));
  if (!peer || peer.id === user.id) return json(res, 400, { error: 'محادثة غير صالحة' });
  const convId = 'd_' + [user.id, peer.id].sort().join('_');
  const exists = await db.prepare('SELECT id FROM conversations WHERE id = ?').get(convId);
  if (!exists) {
    await db.prepare('INSERT INTO conversations (id, type, name, epoch, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .run(convId, 'direct', null, 1, user.id, now());
    const ins = db.prepare('INSERT INTO conversation_members (conv_id, user_id, joined_at, last_read_at) VALUES (?, ?, ?, 0)');
    await ins.run(convId, user.id, now());
    await ins.run(convId, peer.id, now());
    push(peer.id, { type: 'conversation', convId });
    push(user.id, { type: 'conversation', convId });
  }
  json(res, 200, { conversation: await conversationView(convId, user.id) });
});

route('POST', '/api/groups', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const body = await readJson(req);
  const name = String(body.name || '').trim() || 'مجموعة';
  const memberIds = Array.from(new Set([user.id, ...(body.memberIds || [])]));
  const convId = id('g');
  await db.prepare('INSERT INTO conversations (id, type, name, epoch, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(convId, 'group', name, 1, user.id, now());
  const ins = db.prepare('INSERT INTO conversation_members (conv_id, user_id, joined_at, last_read_at) VALUES (?, ?, ?, 0)');
  for (const m of memberIds) await ins.run(convId, m, now());
  await db.prepare("UPDATE conversation_members SET role = 'admin' WHERE conv_id = ? AND user_id = ?").run(convId, user.id);
  for (const m of memberIds) push(m, { type: 'conversation', convId });
  json(res, 200, { conversation: await conversationView(convId, user.id) });
});

route('POST', '/api/groups/:convId/members', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const conv = await db.prepare('SELECT * FROM conversations WHERE id = ?').get(params.convId);
  if (!conv || conv.type !== 'group') return json(res, 404, { error: 'لا توجد مجموعة' });
  if (!(await convMembers(conv.id)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  if (!(await requireGroupAdmin(res, conv.id, user))) return;
  const body = await readJson(req);
  const newMember = await db.prepare('SELECT * FROM users WHERE id = ?').get(String(body.userId || ''));
  if (!newMember) return json(res, 404, { error: 'مستخدم غير موجود' });
  if (!(await convMembers(conv.id)).includes(newMember.id)) {
    await db.prepare('INSERT INTO conversation_members (conv_id, user_id, joined_at, last_read_at) VALUES (?, ?, ?, 0)')
      .run(conv.id, newMember.id, now());
  }
  // New epoch: everyone rotates sender keys, so a new member can never read
  // anything sent before they joined.
  await db.prepare('UPDATE conversations SET epoch = epoch + 1 WHERE id = ?').run(conv.id);
  const updated = await db.prepare('SELECT * FROM conversations WHERE id = ?').get(conv.id);
  for (const m of await convMembers(conv.id)) push(m, { type: 'conversation', convId: conv.id });
  json(res, 200, { conversation: await conversationView(conv.id, user.id), epoch: Number(updated.epoch) });
});

/* ---- الحالات (24 ساعة) ---- */
// Each status is sealed by the author for every other account, so the server
// stores one opaque copy per viewer and can never read the content.
route('POST', '/api/statuses', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const body = await readJson(req);
  const items = Array.isArray(body.items) ? body.items : [];
  if (!items.length) return json(res, 400, { error: 'مفيش محتوى' });
  const kind = String(body.kind || 'text');
  const ttl = Math.min(Math.max(Number(body.ttlMs) || 24 * 3600 * 1000, 60000), 24 * 3600 * 1000);
  const sid = id('st');
  const createdAt = now();
  await db.prepare('INSERT INTO statuses (id, user_id, kind, bg, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(sid, user.id, kind, body.bg ? String(body.bg).slice(0, 20) : null, createdAt, createdAt + ttl);
  const ins = db.prepare(
    'INSERT INTO status_items (status_id, recipient_id, header, iv, ct, sig) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING',
  );
  for (const it of items) {
    const rid = String(it.userId || '');
    if (!rid || rid === user.id) continue;
    const target = await db.prepare('SELECT id FROM users WHERE id = ?').get(rid);
    if (!target) continue;
    await ins.run(sid, rid, JSON.stringify(it.header || {}), it.iv || null, it.ct ? Buffer.from(it.ct, 'base64') : null, it.sig || null);
    push(rid, { type: 'status', userId: user.id });
  }
  json(res, 200, { id: sid, createdAt, expiresAt: createdAt + ttl });
});

route('GET', '/api/statuses', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const t = now();
  await db.prepare('DELETE FROM statuses WHERE expires_at <= ?').run(t);
  await db.prepare('DELETE FROM status_items WHERE status_id NOT IN (SELECT id FROM statuses)').run();
  const mine = await db.prepare('SELECT * FROM statuses WHERE user_id = ? AND expires_at > ? ORDER BY created_at').all(user.id, t);
  const others = await db
    .prepare(
      `SELECT s.*, i.header, i.iv, i.ct, i.sig,
              (SELECT COUNT(*) FROM status_views v WHERE v.status_id = s.id AND v.viewer_id = ?) AS seen
         FROM statuses s JOIN status_items i ON i.status_id = s.id
        WHERE i.recipient_id = ? AND s.expires_at > ? AND s.user_id != ?
        ORDER BY s.user_id, s.created_at`,
    )
    .all(user.id, user.id, t, user.id);
  const mineViews = [];
  for (const m of mine) {
    const views = await db.prepare('SELECT viewer_id, ts FROM status_views WHERE status_id = ? ORDER BY ts').all(m.id);
    mineViews.push({ id: m.id, views: views.map((v) => ({ userId: v.viewer_id, ts: Number(v.ts) })) });
  }
  const authors = {};
  for (const row of others) {
    if (!authors[row.user_id]) {
      const u = await db.prepare('SELECT id, display_name, avatar_color FROM users WHERE id = ?').get(row.user_id);
      authors[row.user_id] = {
        id: row.user_id,
        displayName: u ? u.display_name : 'مستخدم',
        avatarColor: u ? u.avatar_color || null : null,
        items: [],
      };
    }
    authors[row.user_id].items.push({
      id: row.id,
      kind: row.kind,
      bg: row.bg || null,
      createdAt: Number(row.created_at),
      expiresAt: Number(row.expires_at),
      header: JSON.parse(row.header),
      iv: row.iv,
      ct: b64(row.ct),
      sig: row.sig,
      seen: Number(row.seen) > 0,
    });
  }
  json(res, 200, {
    mine: mine.map((m) => ({ id: m.id, kind: m.kind, bg: m.bg || null, createdAt: Number(m.created_at), expiresAt: Number(m.expires_at) })),
    mineViews,
    others: Object.values(authors),
  });
});

route('POST', '/api/statuses/:statusId/view', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const row = await db.prepare('SELECT * FROM statuses WHERE id = ?').get(params.statusId);
  if (!row) return json(res, 404, { error: 'لا توجد حالة' });
  const item = await db.prepare('SELECT status_id FROM status_items WHERE status_id = ? AND recipient_id = ?').get(row.id, user.id);
  if (!item && row.user_id !== user.id) return json(res, 403, { error: 'مش من حقك' });
  await db.prepare('INSERT INTO status_views (status_id, viewer_id, ts) VALUES (?, ?, ?) ON CONFLICT DO NOTHING')
    .run(row.id, user.id, now());
  push(row.user_id, { type: 'status-view', statusId: row.id, viewerId: user.id });
  json(res, 200, { ok: true });
});

route('DELETE', '/api/statuses/:statusId', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const row = await db.prepare('SELECT * FROM statuses WHERE id = ?').get(params.statusId);
  if (!row) return json(res, 404, { error: 'لا توجد حالة' });
  if (row.user_id !== user.id) return json(res, 403, { error: 'مش من حقك' });
  await db.prepare('DELETE FROM status_items WHERE status_id = ?').run(row.id);
  await db.prepare('DELETE FROM status_views WHERE status_id = ?').run(row.id);
  await db.prepare('DELETE FROM statuses WHERE id = ?').run(row.id);
  json(res, 200, { ok: true });
});

/* ---- قوائم البث ---- */
async function broadcastView(row) {
  const members = await db.prepare('SELECT user_id FROM broadcast_members WHERE list_id = ?').all(row.id);
  const users = [];
  for (const m of members) {
    const u = await db.prepare('SELECT id, display_name, avatar_color FROM users WHERE id = ?').get(m.user_id);
    if (u) users.push({ id: u.id, displayName: u.display_name, avatarColor: u.avatar_color || null });
  }
  return { id: row.id, name: row.name, createdAt: Number(row.created_at), members: users };
}

route('GET', '/api/broadcasts', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const rows = await db.prepare('SELECT * FROM broadcast_lists WHERE owner_id = ? ORDER BY created_at').all(user.id);
  const lists = [];
  for (const r of rows) lists.push(await broadcastView(r));
  json(res, 200, { lists });
});

route('POST', '/api/broadcasts', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const body = await readJson(req);
  const name = String(body.name || '').trim().slice(0, 40) || 'قائمة بث';
  const memberIds = Array.from(new Set((body.memberIds || []).map(String))).filter((x) => x && x !== user.id);
  if (!memberIds.length) return json(res, 400, { error: 'اختار عضو واحد على الأقل' });
  const lid = id('bl');
  await db.prepare('INSERT INTO broadcast_lists (id, owner_id, name, created_at) VALUES (?, ?, ?, ?)').run(lid, user.id, name, now());
  const ins = db.prepare('INSERT INTO broadcast_members (list_id, user_id) VALUES (?, ?) ON CONFLICT DO NOTHING');
  for (const m of memberIds) {
    const exists = await db.prepare('SELECT id FROM users WHERE id = ?').get(m);
    if (exists) await ins.run(lid, m);
  }
  const row = await db.prepare('SELECT * FROM broadcast_lists WHERE id = ?').get(lid);
  json(res, 200, { list: await broadcastView(row) });
});

route('POST', '/api/broadcasts/:listId/members', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const row = await db.prepare('SELECT * FROM broadcast_lists WHERE id = ?').get(params.listId);
  if (!row || row.owner_id !== user.id) return json(res, 404, { error: 'لا توجد قائمة' });
  const body = await readJson(req);
  const target = String(body.userId || '');
  if (!target || target === user.id) return json(res, 400, { error: 'عضو غير صالح' });
  if (body.remove) await db.prepare('DELETE FROM broadcast_members WHERE list_id = ? AND user_id = ?').run(row.id, target);
  else await db.prepare('INSERT INTO broadcast_members (list_id, user_id) VALUES (?, ?) ON CONFLICT DO NOTHING').run(row.id, target);
  json(res, 200, { list: await broadcastView(row) });
});

route('DELETE', '/api/broadcasts/:listId', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const row = await db.prepare('SELECT * FROM broadcast_lists WHERE id = ?').get(params.listId);
  if (!row || row.owner_id !== user.id) return json(res, 404, { error: 'لا توجد قائمة' });
  await db.prepare('DELETE FROM broadcast_members WHERE list_id = ?').run(row.id);
  await db.prepare('DELETE FROM broadcast_lists WHERE id = ?').run(row.id);
  json(res, 200, { ok: true });
});

/* ---- إدارة أعضاء المجموعة: للمشرفين بس ---- */
route('POST', '/api/groups/:convId/remove', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const conv = await db.prepare('SELECT * FROM conversations WHERE id = ?').get(params.convId);
  if (!conv || conv.type !== 'group') return json(res, 404, { error: 'لا توجد مجموعة' });
  if (!(await requireGroupAdmin(res, conv.id, user))) return;
  const body = await readJson(req);
  const targetId = String(body.userId || '');
  if (targetId === user.id) return json(res, 400, { error: 'مش ممكن تشيل نفسك' });
  if (!(await convMembers(conv.id)).includes(targetId)) return json(res, 404, { error: 'مش عضو' });
  await db.prepare('DELETE FROM conversation_members WHERE conv_id = ? AND user_id = ?').run(conv.id, targetId);
  // New epoch so the removed member cannot read anything sent from now on.
  await db.prepare('UPDATE conversations SET epoch = epoch + 1 WHERE id = ?').run(conv.id);
  for (const m of await convMembers(conv.id)) push(m, { type: 'conversation', convId: conv.id });
  push(targetId, { type: 'conversation', convId: conv.id, removed: true });
  await logAdmin(user.id, 'group-remove', conv.id, { targetId });
  json(res, 200, { ok: true, epoch: Number(conv.epoch) + 1 });
});

route('POST', '/api/groups/:convId/admins', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const conv = await db.prepare('SELECT * FROM conversations WHERE id = ?').get(params.convId);
  if (!conv || conv.type !== 'group') return json(res, 404, { error: 'لا توجد مجموعة' });
  if (!(await requireGroupAdmin(res, conv.id, user))) return;
  const body = await readJson(req);
  const targetId = String(body.userId || '');
  const makeAdmin = body.admin !== false;
  if (!(await convMembers(conv.id)).includes(targetId)) return json(res, 404, { error: 'مش عضو' });
  if (!makeAdmin) {
    const admins = await db.prepare("SELECT COUNT(*) AS n FROM conversation_members WHERE conv_id = ? AND role = 'admin'").get(conv.id);
    if (Number(admins.n) <= 1) return json(res, 400, { error: 'لازم يفضل مشرف واحد على الأقل' });
  }
  await db.prepare('UPDATE conversation_members SET role = ? WHERE conv_id = ? AND user_id = ?')
    .run(makeAdmin ? 'admin' : 'member', conv.id, targetId);
  for (const m of await convMembers(conv.id)) push(m, { type: 'conversation', convId: conv.id });
  json(res, 200, { ok: true });
});

route('POST', '/api/messages', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const body = await readJson(req);
  const conv = await db.prepare('SELECT * FROM conversations WHERE id = ?').get(String(body.convId || ''));
  if (!conv) return json(res, 404, { error: 'لا توجد محادثة' });
  if (!(await convMembers(conv.id)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  if (!body.header || typeof body.header !== 'object') return json(res, 400, { error: 'header مطلوب' });

  const kind = String(body.kind || 'text');
  const createdAt = now();
  const ttl = Number(body.ttlMs || 0);
  const expiresAt = ttl > 0 ? createdAt + ttl : null;
  const mid = id('m');
  await db.prepare(
    `INSERT INTO messages (id, seq, conv_id, sender_id, kind, header, iv, ct, sig, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    mid, nextSeq(), conv.id, user.id, kind, JSON.stringify(body.header),
    body.iv || null,
    body.ct ? Buffer.from(body.ct, 'base64') : null,
    body.sig || null, createdAt, expiresAt,
  );
  const row = await db.prepare('SELECT * FROM messages WHERE id = ?').get(mid);
  const payload = { type: 'message', message: serializeMessage(row) };
  await pushConv(conv.id, payload, user.id);
  json(res, 200, { message: serializeMessage(row) });
});

route('GET', '/api/messages', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const convId = url.searchParams.get('convId');
  if (!convId) return json(res, 400, { error: 'convId مطلوب' });
  if (!(await convMembers(convId)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  const limit = Math.min(Number(url.searchParams.get('limit') || 200), 500);
  const st = await convState(convId, user.id);
  const rows = await db
    .prepare(
      `SELECT m.* FROM messages m
        WHERE m.conv_id = ? AND m.burned = 0 AND m.created_at > ?
          AND NOT EXISTS (SELECT 1 FROM message_deletions d WHERE d.message_id = m.id AND d.user_id = ?)
        ORDER BY m.seq ASC LIMIT ?`,
    )
    .all(convId, Number(st.cleared_at || 0), user.id, limit);
  const receipts = await db
    .prepare(
      `SELECT r.message_id, r.user_id, r.ts FROM receipts r
         JOIN messages m ON m.id = r.message_id WHERE m.conv_id = ?`,
    )
    .all(convId);
  const starRows = await db.prepare('SELECT message_id FROM starred WHERE user_id = ?').all(user.id);
  const stars = new Set(starRows.map((r) => r.message_id));
  json(res, 200, {
    messages: rows.map((r) => ({ ...serializeMessage(r), starred: stars.has(r.id) })),
    receipts,
    clearedAt: Number(st.cleared_at || 0),
    state: {
      archived: Number(st.archived || 0) === 1,
      pinned: Number(st.pinned || 0) === 1,
      mutedUntil: Number(st.muted_until || 0),
      wallpaper: st.wallpaper || null,
    },
  });
});

route('POST', '/api/read', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const body = await readJson(req);
  const convId = String(body.convId || '');
  if (!(await convMembers(convId)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  const ids = Array.isArray(body.messageIds) ? body.messageIds : [];
  const ts = now();
  const ins = db.prepare('INSERT INTO receipts (message_id, user_id, ts) VALUES (?, ?, ?) ON CONFLICT DO NOTHING');
  for (const mid of ids) await ins.run(mid, user.id, ts);
  await db.prepare('UPDATE conversation_members SET last_read_at = ? WHERE conv_id = ? AND user_id = ?').run(ts, convId, user.id);
  const sender = await db.prepare('SELECT sender_id FROM messages WHERE id = ?').get(ids[0] || '');
  if (sender) push(sender.sender_id, { type: 'receipt', convId, messageIds: ids, userId: user.id, ts });
  json(res, 200, { ok: true });
});

route('POST', '/api/messages/:messageId/burn', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const row = await db.prepare('SELECT * FROM messages WHERE id = ?').get(params.messageId);
  if (!row) return json(res, 404, { error: 'لا توجد رسالة' });
  if (!(await convMembers(row.conv_id)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  await db.prepare('UPDATE messages SET burned = 1, ct = NULL WHERE id = ?').run(row.id);
  await pushConv(row.conv_id, { type: 'burn', messageId: row.id, convId: row.conv_id }, null);
  json(res, 200, { ok: true });
});

/* ---- حذف الرسائل: من عندي / للجميع ---- */
route('POST', '/api/messages/:messageId/delete', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const row = await db.prepare('SELECT * FROM messages WHERE id = ?').get(params.messageId);
  if (!row) return json(res, 404, { error: 'لا توجد رسالة' });
  if (!(await convMembers(row.conv_id)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  const body = await readJson(req);
  const scope = String(body.scope || 'me');

  if (scope === 'all') {
    // Only the author can recall a message, and only the ciphertext goes:
    // the row stays as a tombstone so every device shows the placeholder.
    if (row.sender_id !== user.id) return json(res, 403, { error: 'مسموح لصاحب الرسالة بس' });
    if (Number(row.deleted_at || 0) > 0) return json(res, 200, { ok: true, alreadyDeleted: true });
    const ts = now();
    await db.prepare('UPDATE messages SET deleted_at = ?, deleted_by = ?, ct = NULL, iv = NULL, sig = NULL WHERE id = ?')
      .run(ts, user.id, row.id);
    await db.prepare('DELETE FROM receipts WHERE message_id = ?').run(row.id);
    if (body.fileId) {
      await db.prepare('DELETE FROM files WHERE id = ? AND owner_id = ?').run(String(body.fileId), user.id);
    }
    await pushConv(row.conv_id, { type: 'delete', convId: row.conv_id, messageId: row.id, by: user.id, at: ts }, null);
    return json(res, 200, { ok: true, messageId: row.id });
  }

  // Delete for me: the server remembers the hide, so it stays gone on every
  // device this account signs in from. The other side keeps its copy.
  await db.prepare('INSERT INTO message_deletions (message_id, user_id, ts) VALUES (?, ?, ?) ON CONFLICT DO NOTHING')
    .run(row.id, user.id, now());
  push(user.id, { type: 'delete-for-me', convId: row.conv_id, messageId: row.id });
  json(res, 200, { ok: true, messageId: row.id });
});

/* ---- معلومات الرسالة: مين قرأها وامتى ---- */
route('GET', '/api/messages/:messageId/info', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const row = await db.prepare('SELECT * FROM messages WHERE id = ?').get(params.messageId);
  if (!row) return json(res, 404, { error: 'لا توجد رسالة' });
  if (!(await convMembers(row.conv_id)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  const receipts = await db.prepare('SELECT user_id, ts FROM receipts WHERE message_id = ?').all(row.id);
  const read = new Map(receipts.map((r) => [r.user_id, Number(r.ts)]));
  const members = await db
    .prepare(
      `SELECT u.id, u.display_name FROM conversation_members m JOIN users u ON u.id = m.user_id WHERE m.conv_id = ?`,
    )
    .all(row.conv_id);
  json(res, 200, {
    message: {
      id: row.id,
      convId: row.conv_id,
      senderId: row.sender_id,
      kind: row.kind,
      createdAt: Number(row.created_at),
      deleted: Number(row.deleted_at || 0) > 0,
    },
    members: members
      .filter((m) => m.id !== row.sender_id)
      .map((m) => ({
        id: m.id,
        displayName: m.display_name,
        readAt: read.get(m.id) || null,
        online: isOnline(m.id),
      })),
  });
});

/* ---- نجمة على الرسالة (لكل حساب) ---- */
route('POST', '/api/messages/:messageId/star', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const row = await db.prepare('SELECT * FROM messages WHERE id = ?').get(params.messageId);
  if (!row) return json(res, 404, { error: 'لا توجد رسالة' });
  if (!(await convMembers(row.conv_id)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  const body = await readJson(req);
  const on = body.on !== false;
  if (on) {
    await db.prepare('INSERT INTO starred (message_id, user_id, ts) VALUES (?, ?, ?) ON CONFLICT DO NOTHING')
      .run(row.id, user.id, now());
  } else {
    await db.prepare('DELETE FROM starred WHERE message_id = ? AND user_id = ?').run(row.id, user.id);
  }
  json(res, 200, { ok: true, starred: on });
});

/* ---- مسح المحادثة من عندي ---- */
route('POST', '/api/conversations/:convId/clear', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const convId = params.convId;
  if (!(await convMembers(convId)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  const ts = now();
  const st = await convState(convId, user.id);
  await saveConvState(convId, user.id, { ...st, cleared_at: ts });
  // Real removal once nobody in the conversation still needs the ciphertext:
  // every member has cleared past it (or recalled it).
  const states = await db.prepare('SELECT cleared_at FROM conv_state WHERE conv_id = ?').all(convId);
  const members = await convMembers(convId);
  if (states.length >= members.length) {
    const minCleared = Math.min(...states.map((s) => Number(s.cleared_at || 0)));
    if (minCleared > 0) {
      await db.prepare('DELETE FROM messages WHERE conv_id = ? AND created_at <= ? AND deleted_at IS NOT NULL').run(convId, minCleared);
      await db.prepare('DELETE FROM messages WHERE conv_id = ? AND created_at <= ?').run(convId, minCleared);
    }
  }
  push(user.id, { type: 'clear', convId, clearedAt: ts });
  json(res, 200, { ok: true, clearedAt: ts });
});

/* ---- أرشفة / تثبيت / كتم / خلفية ---- */
route('POST', '/api/conversations/:convId/state', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const convId = params.convId;
  if (!(await convMembers(convId)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  const body = await readJson(req);
  const cur = await convState(convId, user.id);
  const next = {
    cleared_at: Number(cur.cleared_at || 0),
    archived: body.archived === undefined ? Number(cur.archived || 0) : (body.archived ? 1 : 0),
    pinned: body.pinned === undefined ? Number(cur.pinned || 0) : (body.pinned ? 1 : 0),
    muted_until: body.mutedUntil === undefined ? Number(cur.muted_until || 0) : (Number(body.mutedUntil) || 0),
    wallpaper: body.wallpaper === undefined ? cur.wallpaper : (body.wallpaper ? String(body.wallpaper).slice(0, 40) : null),
  };
  await saveConvState(convId, user.id, next);
  const state = {
    archived: Number(next.archived) === 1,
    pinned: Number(next.pinned) === 1,
    mutedUntil: Number(next.muted_until),
    wallpaper: next.wallpaper || null,
  };
  push(user.id, { type: 'conv-state', convId, state });
  json(res, 200, { state });
});

route('POST', '/api/files', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const convId = url.searchParams.get('convId') || null;
  if (convId && !(await convMembers(convId)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  const bytes = await readBody(req);
  if (!bytes.length) return json(res, 400, { error: 'ملف فارغ' });
  const settings = await getSettings();
  if (bytes.length > settings.maxFileMb * 1024 * 1024) {
    return json(res, 413, { error: `الحد الأقصى للملف ${settings.maxFileMb} ميجا` });
  }
  const fid = id('f');
  const ttl = Number(url.searchParams.get('ttlMs') || 0);
  // Ciphertext only — the key travels inside the encrypted message, never here.
  await db.prepare('INSERT INTO files (id, owner_id, conv_id, size, sha256, data, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .run(fid, user.id, convId, bytes.length, crypto.createHash('sha256').update(bytes).digest('hex'), bytes, now(), ttl > 0 ? now() + ttl : null);
  json(res, 200, { id: fid, size: bytes.length });
});

route('GET', '/api/files/:fileId', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const row = await db.prepare('SELECT id, owner_id, conv_id, size, data FROM files WHERE id = ?').get(params.fileId);
  if (!row || !row.data) return json(res, 404, { error: 'لا يوجد ملف' });
  if (row.owner_id !== user.id && !(row.conv_id && (await convMembers(row.conv_id)).includes(user.id))) {
    return json(res, 403, { error: 'ممنوع' });
  }
  const bytes = Buffer.from(row.data);
  res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': bytes.length, 'cache-control': 'no-store' });
  res.end(bytes);
});

route('POST', '/api/typing', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const body = await readJson(req);
  const convId = String(body.convId || '');
  if (!(await convMembers(convId)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  await pushConv(convId, { type: 'typing', convId, userId: user.id, name: user.display_name }, user.id);
  json(res, 200, { ok: true });
});

route('GET', '/api/events', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-store',
    connection: 'keep-alive',
    'x-accel-buffering': 'no',
  });
  res.write(': connected\n\n');
  if (!streams.has(user.id)) streams.set(user.id, new Set());
  streams.get(user.id).add(res);
  db.prepare('UPDATE users SET last_seen_at = ? WHERE id = ?').run(now(), user.id).catch(() => {});
  const keepAlive = setInterval(() => res.write(': ping\n\n'), 20000);
  req.on('close', () => {
    clearInterval(keepAlive);
    const set = streams.get(user.id);
    if (set) { set.delete(res); if (!set.size) streams.delete(user.id); }
    db.prepare('UPDATE users SET last_seen_at = ? WHERE id = ?').run(now(), user.id).catch(() => {});
  });
});

/* ------------------------------------------------------------------ */
/* owner control panel — accounts and settings, never message content  */
/* ------------------------------------------------------------------ */

const count = async (sql, ...p) => Number((await db.prepare(sql).get(...p)).n || 0);

route('GET', '/api/admin/overview', async (req, res, url) => {
  const owner = await requireOwner(req, res, url);
  if (!owner) return;
  const dayAgo = now() - 24 * 60 * 60 * 1000;
  json(res, 200, {
    appName: APP_NAME,
    storage: db.kind,
    uptime: Math.round(process.uptime()),
    users: await count('SELECT COUNT(*) AS n FROM users'),
    banned: await count('SELECT COUNT(*) AS n FROM users WHERE banned = 1'),
    newToday: await count('SELECT COUNT(*) AS n FROM users WHERE created_at >= ?', dayAgo),
    activeToday: await count('SELECT COUNT(*) AS n FROM users WHERE last_seen_at >= ?', dayAgo),
    online: streams.size,
    messages: await count('SELECT COUNT(*) AS n FROM messages'),
    conversations: await count('SELECT COUNT(*) AS n FROM conversations'),
    groups: await count("SELECT COUNT(*) AS n FROM conversations WHERE type = 'group'"),
    files: await count('SELECT COUNT(*) AS n FROM files'),
    fileBytes: await count('SELECT COALESCE(SUM(size), 0) AS n FROM files'),
    ownerEmail: owner.email,
    settings: await getSettings(),
  });
});

route('GET', '/api/admin/users', async (req, res, url) => {
  const owner = await requireOwner(req, res, url);
  if (!owner) return;
  const q = String(url.searchParams.get('q') || '').trim().toLowerCase();
  const rows = await db.prepare('SELECT * FROM users ORDER BY created_at DESC LIMIT 200').all();
  const out = [];
  for (const r of rows) {
    if (q && !`${r.email || ''} ${r.display_name || ''}`.toLowerCase().includes(q)) continue;
    out.push({
      id: r.id,
      email: r.email,
      displayName: r.display_name,
      role: r.role || 'user',
      banned: Number(r.banned || 0) === 1,
      online: isOnline(r.id),
      createdAt: Number(r.created_at),
      lastSeenAt: Number(r.last_seen_at || 0),
      messages: await count('SELECT COUNT(*) AS n FROM messages WHERE sender_id = ?', r.id),
      conversations: await count('SELECT COUNT(*) AS n FROM conversation_members WHERE user_id = ?', r.id),
      sessions: await count('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', r.id),
    });
  }
  json(res, 200, { users: out });
});

route('POST', '/api/admin/users/:userId/ban', async (req, res, url, params) => {
  const owner = await requireOwner(req, res, url);
  if (!owner) return;
  const target = await db.prepare('SELECT * FROM users WHERE id = ?').get(params.userId);
  if (!target) return json(res, 404, { error: 'مفيش مستخدم بالمعرف ده' });
  if ((target.role || 'user') === 'owner') return json(res, 403, { error: 'حساب المالك مش بيتوقف' });
  const body = await readJson(req);
  const banned = body.banned === false ? 0 : 1;
  await db.prepare('UPDATE users SET banned = ? WHERE id = ?').run(banned, target.id);
  if (banned) await db.prepare('DELETE FROM sessions WHERE user_id = ?').run(target.id);
  await logAdmin(owner.id, banned ? 'ban' : 'unban', target.id, { email: target.email });
  json(res, 200, { ok: true, banned: !!banned });
});

route('POST', '/api/admin/users/:userId/logout', async (req, res, url, params) => {
  const owner = await requireOwner(req, res, url);
  if (!owner) return;
  const target = await db.prepare('SELECT * FROM users WHERE id = ?').get(params.userId);
  if (!target) return json(res, 404, { error: 'مفيش مستخدم بالمعرف ده' });
  await db.prepare('DELETE FROM sessions WHERE user_id = ?').run(target.id);
  await logAdmin(owner.id, 'force-logout', target.id, { email: target.email });
  json(res, 200, { ok: true });
});

route('DELETE', '/api/admin/users/:userId', async (req, res, url, params) => {
  const owner = await requireOwner(req, res, url);
  if (!owner) return;
  const target = await db.prepare('SELECT * FROM users WHERE id = ?').get(params.userId);
  if (!target) return json(res, 404, { error: 'مفيش مستخدم بالمعرف ده' });
  if (target.id === owner.id) return json(res, 403, { error: 'مش ممكن تحذف حسابك' });
  if ((target.role || 'user') === 'owner') return json(res, 403, { error: 'حساب المالك مش بيتحذف' });
  await db.prepare('DELETE FROM sessions WHERE user_id = ?').run(target.id);
  await db.prepare('DELETE FROM conversation_members WHERE user_id = ?').run(target.id);
  await db.prepare('DELETE FROM users WHERE id = ?').run(target.id);
  await logAdmin(owner.id, 'delete-user', target.id, { email: target.email });
  json(res, 200, { ok: true });
});

route('POST', '/api/admin/settings', async (req, res, url) => {
  const owner = await requireOwner(req, res, url);
  if (!owner) return;
  const body = await readJson(req);
  if (typeof body.registrationOpen === 'boolean') {
    await setSetting('registration_open', body.registrationOpen ? '1' : '0');
  }
  if (typeof body.announcement === 'string') {
    await setSetting('announcement', body.announcement.slice(0, 500));
  }
  if (body.maxFileMb !== undefined) {
    const mb = Math.max(1, Math.min(25, Number(body.maxFileMb) || 8));
    await setSetting('max_file_mb', String(mb));
  }
  await logAdmin(owner.id, 'settings', null, {
    registrationOpen: body.registrationOpen,
    announcement: typeof body.announcement === 'string' ? body.announcement.slice(0, 80) : undefined,
    maxFileMb: body.maxFileMb,
  });
  json(res, 200, { ok: true, settings: await getSettings() });
});

route('GET', '/api/admin/log', async (req, res, url) => {
  const owner = await requireOwner(req, res, url);
  if (!owner) return;
  const rows = await db.prepare('SELECT * FROM admin_log ORDER BY created_at DESC LIMIT 60').all();
  json(res, 200, {
    log: rows.map((r) => ({
      id: r.id, action: r.action, target: r.target,
      detail: r.detail ? JSON.parse(r.detail) : null,
      createdAt: Number(r.created_at),
    })),
  });
});

/* ------------------------------------------------------------------ */
/* expiry sweeper                                                      */
/* ------------------------------------------------------------------ */

setInterval(async () => {
  try {
    const t = now();
    if (process.env.CHAT_DEBUG_SWEEP) console.log('[chat] tick', t);
    const expired = await db.prepare('SELECT id, conv_id, expires_at FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?').all(t);
    if (process.env.CHAT_DEBUG_SWEEP) console.log('[chat] sweep', t, 'expired:', expired.length);
    for (const row of expired) {
      await db.prepare('DELETE FROM messages WHERE id = ?').run(row.id);
      await pushConv(row.conv_id, { type: 'burn', messageId: row.id, convId: row.conv_id }, null);
    }
    await db.prepare('DELETE FROM files WHERE expires_at IS NOT NULL AND expires_at <= ?').run(t);
    const dead = await db.prepare('SELECT id FROM statuses WHERE expires_at <= ?').all(t);
    for (const s of dead) {
      await db.prepare('DELETE FROM status_items WHERE status_id = ?').run(s.id);
      await db.prepare('DELETE FROM status_views WHERE status_id = ?').run(s.id);
      await db.prepare('DELETE FROM statuses WHERE id = ?').run(s.id);
    }
  } catch (e) {
    console.warn('[chat] sweeper error', e.message);
  }
}, 3000).unref();

/* ------------------------------------------------------------------ */
/* server                                                              */
/* ------------------------------------------------------------------ */

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;
  try {
    if (!pathname.startsWith('/api/')) { serveStatic(req, res, pathname); return; }
    for (const r of routes) {
      if (r.method !== req.method) continue;
      const m = pathname.match(r.rx);
      if (!m) continue;
      const params = {};
      r.keys.forEach((k, i) => { params[k] = decodeURIComponent(m[i + 1]); });
      await r.handler(req, res, url, params);
      return;
    }
    json(res, 404, { error: 'not found' });
  } catch (err) {
    if (!res.headersSent) json(res, 500, { error: String((err && err.message) || err) });
    else res.end();
  }
});

server.listen(PORT, HOST, () => {
  console.log(`[chat] listening on http://${HOST}:${PORT}`);
  console.log(`[chat] storage: ${db.kind}${db.kind === 'sqlite' ? ' at ' + DATA_DIR : ''}`);
});

for (const sig of ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => { server.close(() => process.exit(0)); });
}

export { server, db };
