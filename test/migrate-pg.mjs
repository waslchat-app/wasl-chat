/*
 * migrate-pg.mjs — proves the upgrade path on a real Postgres engine:
 * an old database (username accounts, no email column) is migrated in place,
 * the legacy account can still sign in, and the new owner claim works.
 */
import { PGlite } from '@electric-sql/pglite';
import { PGLiteSocketServer } from '@electric-sql/pglite-socket';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';

const PG_PORT = 55433;
const APP_PORT = 4189;

const OLD_SCHEMA = `
  CREATE TABLE users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    pw_hash TEXT NOT NULL,
    pw_salt TEXT NOT NULL,
    identity_pub TEXT NOT NULL,
    sign_pub TEXT NOT NULL,
    created_at BIGINT NOT NULL
  );
  CREATE TABLE sessions (token TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at BIGINT NOT NULL);
  CREATE TABLE conversations (id TEXT PRIMARY KEY, type TEXT NOT NULL, name TEXT, epoch INTEGER NOT NULL DEFAULT 1, created_by TEXT, created_at BIGINT NOT NULL);
  CREATE TABLE conversation_members (conv_id TEXT NOT NULL, user_id TEXT NOT NULL, joined_at BIGINT NOT NULL, last_read_at BIGINT NOT NULL DEFAULT 0, PRIMARY KEY (conv_id, user_id));
  CREATE TABLE messages (id TEXT PRIMARY KEY, seq BIGINT NOT NULL, conv_id TEXT NOT NULL, sender_id TEXT NOT NULL, kind TEXT NOT NULL, header TEXT NOT NULL, iv TEXT, ct BYTEA, sig TEXT, created_at BIGINT NOT NULL, expires_at BIGINT, burned INTEGER NOT NULL DEFAULT 0);
  CREATE TABLE receipts (message_id TEXT NOT NULL, user_id TEXT NOT NULL, ts BIGINT NOT NULL, PRIMARY KEY (message_id, user_id));
  CREATE TABLE files (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, conv_id TEXT, size INTEGER NOT NULL, sha256 TEXT, data BYTEA, created_at BIGINT NOT NULL, expires_at BIGINT);
`;

const pglite = await PGlite.create();
await pglite.exec(OLD_SCHEMA);
const salt = crypto.randomBytes(16).toString('hex');
const hash = crypto.scryptSync('old-password-123', salt, 64).toString('hex');
await pglite.query(
  `INSERT INTO users (id, username, display_name, pw_hash, pw_salt, identity_pub, sign_pub, created_at)
   VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
  ['u_legacy0001', 'saad', 'سعد', hash, salt, 'pub-identity', 'pub-sign', Date.now()],
);

const pgServer = new PGLiteSocketServer({ db: pglite, port: PG_PORT, host: '127.0.0.1', maxConnections: 10 });
await pgServer.start();

const env = {
  ...process.env,
  PORT: String(APP_PORT),
  DATABASE_URL: `postgresql://postgres@127.0.0.1:${PG_PORT}/postgres?sslmode=disable`,
  CHAT_DATA_DIR: '/tmp/dark-migrate-data',
  PG_POOL_MAX: '1',
};
const app = spawn(process.execPath, ['--experimental-sqlite', 'server/index.js'], { cwd: process.cwd(), env, stdio: ['ignore', 'pipe', 'pipe'] });
let appErr = '';
app.stderr.on('data', (d) => { const s = String(d); if (!/ExperimentalWarning|trace-warnings/.test(s)) appErr += s; });
app.stdout.on('data', () => {});

let pass = 0, fail = 0;
const check = (name, ok, extra = '') => { if (ok) { pass++; console.log('  ✅ ' + name); } else { fail++; console.log('  ❌ ' + name + ' ' + extra); } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const base = `http://127.0.0.1:${APP_PORT}`;
for (let i = 0; i < 40; i++) {
  try { if ((await fetch(base + '/api/health')).ok) break; } catch {}
  await sleep(250);
}
const health = await fetch(base + '/api/health').then((r) => r.json()).catch(() => ({}));
check('التطبيق قام على قاعدة قديمة بعد الترقية', health.app === 'DARK', JSON.stringify(health) + appErr.slice(0, 300));

const login = await fetch(base + '/api/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'saad', password: 'old-password-123' }) });
const loginBody = await login.json();
check('الحساب القديم بيدخل باسم المستخدم القديم', login.ok && loginBody.user && loginBody.user.displayName === 'سعد', JSON.stringify(loginBody).slice(0, 200));
check('الحساب القديم لسه مش مالك', loginBody.user && loginBody.user.role === 'user');

const cfg = await fetch(base + '/api/config').then((r) => r.json());
check('الإعدادات الافتراضية اتزرعت', cfg.appName === 'DARK' && cfg.registrationOpen === true && cfg.ownerClaimed === false, JSON.stringify(cfg));

// claim ownership by renaming to admin1
const claim = await fetch(base + '/api/me/profile', {
  method: 'POST',
  headers: { 'content-type': 'application/json', authorization: 'Bearer ' + loginBody.token },
  body: JSON.stringify({ displayName: 'admin1' }),
});
const claimBody = await claim.json();
check('الاسم admin1 بيملك التطبيق مرة واحدة', claim.ok && claimBody.user.role === 'owner', JSON.stringify(claimBody).slice(0, 200));

const overview = await fetch(base + '/api/admin/overview', { headers: { authorization: 'Bearer ' + loginBody.token } }).then((r) => r.json());
check('لوحة المالك شغالة على القاعدة المترقّية', overview.users === 1 && !!overview.ownerEmail === false, JSON.stringify(overview).slice(0, 200));

app.kill();
await pgServer.stop();
await pglite.close();
console.log(`\n=== ${pass} ناجح، ${fail} فاشل ===`);
process.exitCode = fail ? 1 : 0;
