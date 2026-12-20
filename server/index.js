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
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name,
    identityPub: row.identity_pub,
    signPub: row.sign_pub,
  };
}

function serializeMessage(row) {
  return {
    id: row.id,
    convId: row.conv_id,
    senderId: row.sender_id,
    kind: row.kind,
    header: JSON.parse(row.header),
    iv: row.iv,
    ct: b64(row.ct),
    sig: row.sig,
    createdAt: Number(row.created_at),
    expiresAt: row.expires_at ? Number(row.expires_at) : null,
  };
}

async function conversationView(convId, viewerId) {
  const conv = await db.prepare('SELECT * FROM conversations WHERE id = ?').get(convId);
  if (!conv) return null;
  const members = await db
    .prepare(
      `SELECT u.id, u.username, u.display_name, u.identity_pub, u.sign_pub, m.last_read_at
         FROM conversation_members m JOIN users u ON u.id = m.user_id
        WHERE m.conv_id = ?`,
    )
    .all(convId);
  const last = await db
    .prepare('SELECT * FROM messages WHERE conv_id = ? ORDER BY seq DESC LIMIT 1')
    .get(convId);
  const mine = members.find((m) => m.id === viewerId);
  const unread = await db
    .prepare('SELECT COUNT(*) AS n FROM messages WHERE conv_id = ? AND sender_id != ? AND created_at > ?')
    .get(convId, viewerId, mine ? Number(mine.last_read_at) : 0);
  return {
    id: conv.id,
    type: conv.type,
    name: conv.name,
    epoch: Number(conv.epoch),
    createdAt: Number(conv.created_at),
    members: members.map((m) => ({
      id: m.id,
      username: m.username,
      displayName: m.display_name,
      identityPub: m.identity_pub,
      signPub: m.sign_pub,
    })),
    lastMessageAt: last ? Number(last.created_at) : Number(conv.created_at),
    unread: Number(unread.n),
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
  return (await db.prepare('SELECT * FROM users WHERE id = ?').get(session.user_id)) || null;
}

async function requireUser(req, res, url) {
  const user = await authUser(req, url);
  if (!user) { json(res, 401, { error: 'unauthorized' }); return null; }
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
  const body = await readJson(req);
  const username = String(body.username || '').trim().toLowerCase();
  const displayName = String(body.displayName || username).trim();
  const password = String(body.password || '');
  if (!/^[a-z0-9_.-]{3,32}$/.test(username)) return json(res, 400, { error: 'اسم المستخدم غير صالح (3-32 حرف لاتيني أو رقم)' });
  if (password.length < 6) return json(res, 400, { error: 'كلمة المرور قصيرة (6 أحرف على الأقل)' });
  if (!body.identityPub || !body.signPub) return json(res, 400, { error: 'مفاتيح التشفير مطلوبة' });
  if (await db.prepare('SELECT id FROM users WHERE username = ?').get(username)) {
    return json(res, 409, { error: 'اسم المستخدم محجوز' });
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const uid = id('u');
  await db.prepare(
    `INSERT INTO users (id, username, display_name, pw_hash, pw_salt, identity_pub, sign_pub, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(uid, username, displayName, hashPassword(password, salt), salt, body.identityPub, body.signPub, now());
  const t = token();
  await db.prepare('INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)').run(t, uid, now());
  const user = await db.prepare('SELECT * FROM users WHERE id = ?').get(uid);
  json(res, 200, { token: t, user: publicUser(user) });
});

route('POST', '/api/login', async (req, res) => {
  const body = await readJson(req);
  const username = String(body.username || '').trim().toLowerCase();
  const row = await db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!row || hashPassword(String(body.password || ''), row.pw_salt) !== row.pw_hash) {
    return json(res, 401, { error: 'اسم المستخدم أو كلمة المرور غلط' });
  }
  const t = token();
  await db.prepare('INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)').run(t, row.id, now());
  json(res, 200, { token: t, user: publicUser(row) });
});

route('GET', '/api/me', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  json(res, 200, { user: publicUser(user) });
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
  json(res, 200, { ok: true, users: Number(row.users), storage: db.kind, uptime: Math.round(process.uptime()) });
});

route('GET', '/api/users', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const rows = await db.prepare('SELECT * FROM users WHERE id != ? ORDER BY display_name').all(user.id);
  json(res, 200, { users: rows.map(publicUser) });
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
  views.sort((a, b) => b.lastMessageAt - a.lastMessageAt);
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
  for (const m of memberIds) push(m, { type: 'conversation', convId });
  json(res, 200, { conversation: await conversationView(convId, user.id) });
});

route('POST', '/api/groups/:convId/members', async (req, res, url, params) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const conv = await db.prepare('SELECT * FROM conversations WHERE id = ?').get(params.convId);
  if (!conv || conv.type !== 'group') return json(res, 404, { error: 'لا توجد مجموعة' });
  if (!(await convMembers(conv.id)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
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
  const rows = await db
    .prepare('SELECT * FROM messages WHERE conv_id = ? AND burned = 0 ORDER BY seq ASC LIMIT ?')
    .all(convId, limit);
  const receipts = await db
    .prepare(
      `SELECT r.message_id, r.user_id, r.ts FROM receipts r
         JOIN messages m ON m.id = r.message_id WHERE m.conv_id = ?`,
    )
    .all(convId);
  json(res, 200, { messages: rows.map(serializeMessage), receipts });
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

route('POST', '/api/files', async (req, res, url) => {
  const user = await requireUser(req, res, url);
  if (!user) return;
  const convId = url.searchParams.get('convId') || null;
  if (convId && !(await convMembers(convId)).includes(user.id)) return json(res, 403, { error: 'لست عضوًا' });
  const bytes = await readBody(req);
  if (!bytes.length) return json(res, 400, { error: 'ملف فارغ' });
  if (bytes.length > 8 * 1024 * 1024) return json(res, 413, { error: 'الحد الأقصى للملف 8 ميجا' });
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
  const keepAlive = setInterval(() => res.write(': ping\n\n'), 20000);
  req.on('close', () => {
    clearInterval(keepAlive);
    const set = streams.get(user.id);
    if (set) { set.delete(res); if (!set.size) streams.delete(user.id); }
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
