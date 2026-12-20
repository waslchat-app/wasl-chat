/*
 * pg-smoke.mjs — runs the whole app against a real Postgres engine (PGlite,
 * Postgres compiled to WASM, speaking the Postgres wire protocol on a local
 * port). This proves the hosted configuration works, not just the SQLite one.
 *
 * Run:  node test/pg-smoke.mjs
 */
import { PGlite } from '@electric-sql/pglite';
import { PGLiteSocketServer } from '@electric-sql/pglite-socket';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, '..');
const PG_PORT = 55432;
const APP_PORT = 4188;

const pglite = await PGlite.create();
const pgServer = new PGLiteSocketServer({ db: pglite, port: PG_PORT, host: '127.0.0.1', maxConnections: 10 });
await pgServer.start();
console.log(`[pg] PGlite listening on 127.0.0.1:${PG_PORT}`);

const env = {
  ...process.env,
  PORT: String(APP_PORT),
  DATABASE_URL: `postgresql://postgres@127.0.0.1:${PG_PORT}/postgres?sslmode=disable`,
  CHAT_DATA_DIR: '/tmp/sakinah-pg-data', PG_POOL_MAX: '1',
};

const app = spawn(process.execPath, ['--experimental-sqlite', 'server/index.js'], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
app.stdout.on('data', (d) => process.stdout.write(`[app ${new Date().toISOString().slice(14,23)}] ${d}`));
app.stderr.on('data', (d) => {
  const s = String(d);
  if (!/ExperimentalWarning|trace-warnings/.test(s)) process.stderr.write(`[app!] ${s}`);
});

await new Promise((r) => setTimeout(r, 2500));

const health = await fetch(`http://127.0.0.1:${APP_PORT}/api/health`).then((r) => r.json()).catch((e) => ({ error: String(e) }));
console.log('[pg] health:', JSON.stringify(health));

const test = spawn(process.execPath, ['--experimental-sqlite', 'test/e2e-node.js'], {
  cwd: ROOT,
  env: { ...env, CHAT_URL: `http://127.0.0.1:${APP_PORT}`, CHAT_STORAGE: 'postgres' },
  stdio: 'inherit',
});

const code = await new Promise((r) => test.on('exit', r));

// Look straight into Postgres: the ciphertext, and whether any plaintext leaked.
const rows = await pglite.query('SELECT kind, octet_length(ct) AS len, encode(ct, \'hex\') AS hex FROM messages WHERE ct IS NOT NULL ORDER BY seq DESC LIMIT 3');
console.log('\n[pg] rows in Postgres:', rows.rows.length);
for (const r of rows.rows) console.log(`   ${r.kind}: ${r.len} bytes -> ${String(r.hex).slice(0, 32)}…`);

const ttlRows = await pglite.query('SELECT id, expires_at, created_at, pg_typeof(expires_at) AS t FROM messages ORDER BY seq DESC LIMIT 5');
console.log('[pg] ttl sample:', JSON.stringify(ttlRows.rows));
const all = await pglite.query('SELECT ct FROM messages WHERE ct IS NOT NULL');
const blob = all.rows.map((r) => Buffer.from(r.ct)).reduce((a, b) => Buffer.concat([a, b]), Buffer.alloc(0));
const needles = ['أول رسالة مشفّرة', 'رسالة رقم 5', 'أهلاً بيكم'];
const leaked = needles.filter((n) => blob.includes(Buffer.from(n, 'utf8')));
console.log('[pg] plaintext found in Postgres bytea?', leaked.length ? `LEAK ${leaked}` : 'no');

app.kill();
await pgServer.stop();
await pglite.close();
process.exitCode = code === 0 && !leaked.length ? 0 : 1;
