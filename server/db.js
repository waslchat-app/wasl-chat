// db.js — storage layer with two drivers behind one async interface:
//
//   sqlite  : local file (default, zero setup, great for dev and for a VPS)
//   postgres: any Postgres URL (Neon/Supabase free tiers), used when the host
//             has no persistent disk — which is every free web host.
//
// Either way the schema stores only ciphertext plus routing metadata. The
// account tables (users/sessions/settings) hold account data, never message
// content.
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const USERS_TABLE = (bigint) => `
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT,
      email TEXT,
      display_name TEXT NOT NULL,
      pw_hash TEXT NOT NULL,
      pw_salt TEXT NOT NULL,
      identity_pub TEXT NOT NULL,
      sign_pub TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      banned INTEGER NOT NULL DEFAULT 0,
      avatar_color TEXT,
      created_at ${bigint} NOT NULL,
      last_seen_at ${bigint} NOT NULL DEFAULT 0
    );
`;

const REST_TABLE = (bigint, blob) => `
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      created_at ${bigint} NOT NULL,
      expires_at ${bigint} NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS conversations (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      name TEXT,
      epoch INTEGER NOT NULL DEFAULT 1,
      created_by TEXT,
      created_at ${bigint} NOT NULL
    );
    CREATE TABLE IF NOT EXISTS conversation_members (
      conv_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      joined_at ${bigint} NOT NULL,
      last_read_at ${bigint} NOT NULL DEFAULT 0,
      role TEXT NOT NULL DEFAULT 'member',
      PRIMARY KEY (conv_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS messages (
      id TEXT PRIMARY KEY,
      seq ${bigint} NOT NULL,
      conv_id TEXT NOT NULL,
      sender_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      header TEXT NOT NULL,
      iv TEXT,
      ct ${blob},
      sig TEXT,
      created_at ${bigint} NOT NULL,
      expires_at ${bigint},
      burned INTEGER NOT NULL DEFAULT 0,
      deleted_at ${bigint},
      deleted_by TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages (conv_id, seq);
    CREATE TABLE IF NOT EXISTS message_deletions (
      message_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      ts ${bigint} NOT NULL,
      PRIMARY KEY (message_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS conv_state (
      conv_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      cleared_at ${bigint} NOT NULL DEFAULT 0,
      archived INTEGER NOT NULL DEFAULT 0,
      pinned INTEGER NOT NULL DEFAULT 0,
      muted_until ${bigint} NOT NULL DEFAULT 0,
      wallpaper TEXT,
      PRIMARY KEY (conv_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS statuses (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      bg TEXT,
      created_at ${bigint} NOT NULL,
      expires_at ${bigint} NOT NULL
    );
    CREATE TABLE IF NOT EXISTS status_items (
      status_id TEXT NOT NULL,
      recipient_id TEXT NOT NULL,
      header TEXT NOT NULL,
      iv TEXT,
      ct ${blob},
      sig TEXT,
      PRIMARY KEY (status_id, recipient_id)
    );
    CREATE TABLE IF NOT EXISTS status_views (
      status_id TEXT NOT NULL,
      viewer_id TEXT NOT NULL,
      ts ${bigint} NOT NULL,
      PRIMARY KEY (status_id, viewer_id)
    );
    CREATE TABLE IF NOT EXISTS broadcast_lists (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      name TEXT NOT NULL,
      created_at ${bigint} NOT NULL
    );
    CREATE TABLE IF NOT EXISTS broadcast_members (
      list_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      PRIMARY KEY (list_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS starred (
      message_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      ts ${bigint} NOT NULL,
      PRIMARY KEY (message_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS receipts (
      message_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      ts ${bigint} NOT NULL,
      PRIMARY KEY (message_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS files (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      conv_id TEXT,
      size INTEGER NOT NULL,
      sha256 TEXT,
      data ${blob},
      created_at ${bigint} NOT NULL,
      expires_at ${bigint}
    );
    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value TEXT
    );
    CREATE TABLE IF NOT EXISTS admin_log (
      id TEXT PRIMARY KEY,
      actor_id TEXT,
      action TEXT NOT NULL,
      target TEXT,
      detail TEXT,
      created_at ${bigint} NOT NULL
    );
`;

const SCHEMA = {
  sqlite: USERS_TABLE('BIGINT') + REST_TABLE('BIGINT', 'BLOB'),
  postgres: USERS_TABLE('BIGINT') + REST_TABLE('BIGINT', 'BYTEA'),
};

/* ------------------------------------------------------------------ */
/* migrations for databases created by the first version of the app    */
/* ------------------------------------------------------------------ */

const NEW_USER_COLUMNS = [
  ['email', 'TEXT'],
  ['role', "TEXT NOT NULL DEFAULT 'user'"],
  ['banned', 'INTEGER NOT NULL DEFAULT 0'],
  ['avatar_color', 'TEXT'],
  ['last_seen_at', 'BIGINT NOT NULL DEFAULT 0'],
];

async function migrateSqlite(driver) {
  const cols = async (table) => {
    try {
      const rows = await driver.prepare(`PRAGMA table_info(${table})`).all();
      return rows.map((r) => r.name);
    } catch {
      return [];
    }
  };
  const have = await cols('users');
  for (const [name, type] of NEW_USER_COLUMNS) {
    if (!have.includes(name)) await driver.exec(`ALTER TABLE users ADD COLUMN ${name} ${type}`);
  }
  if (!(await cols('sessions')).includes('expires_at')) {
    await driver.exec('ALTER TABLE sessions ADD COLUMN expires_at BIGINT NOT NULL DEFAULT 0');
  }
  const mmcols = await cols('conversation_members');
  if (!mmcols.includes('role')) await driver.exec("ALTER TABLE conversation_members ADD COLUMN role TEXT NOT NULL DEFAULT 'member'");
  const mcols = await cols('messages');
  if (!mcols.includes('deleted_at')) await driver.exec('ALTER TABLE messages ADD COLUMN deleted_at BIGINT');
  if (!mcols.includes('deleted_by')) await driver.exec('ALTER TABLE messages ADD COLUMN deleted_by TEXT');
  await driver.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users (email)');
}

async function migratePostgres(driver) {
  await driver.exec(`
    ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS banned INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_color TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS last_seen_at BIGINT NOT NULL DEFAULT 0;
    ALTER TABLE users ALTER COLUMN username DROP NOT NULL;
    ALTER TABLE sessions ADD COLUMN IF NOT EXISTS expires_at BIGINT NOT NULL DEFAULT 0;
    ALTER TABLE conversation_members ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'member';
    ALTER TABLE messages ADD COLUMN IF NOT EXISTS deleted_at BIGINT;
    ALTER TABLE messages ADD COLUMN IF NOT EXISTS deleted_by TEXT;
    CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users (email);
  `);
}

/* ------------------------------------------------------------------ */
/* sqlite driver (node:sqlite, built into Node 22)                     */
/* ------------------------------------------------------------------ */

function sqliteDriver(file) {
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL;');
  return {
    kind: 'sqlite',
    async exec(sql) { db.exec(sql); },
    prepare(sql) {
      const stmt = db.prepare(sql);
      const clean = (v) => (v === undefined ? null : v);
      return {
        async run(...p) { return stmt.run(...p.map(clean)); },
        async get(...p) { return stmt.get(...p.map(clean)); },
        async all(...p) { return stmt.all(...p.map(clean)); },
      };
    },
    async close() { db.close(); },
  };
}

/* ------------------------------------------------------------------ */
/* postgres driver                                                     */
/* ------------------------------------------------------------------ */

export function postgresDriver(queryFn) {
  const toPg = (sql) => {
    let i = 0;
    return sql.replace(/\?/g, () => '$' + (++i));
  };
  const norm = (p) => p.map((v) => (v instanceof Uint8Array ? Buffer.from(v) : v));
  return {
    kind: 'postgres',
    async exec(sql) { await queryFn(sql, []); },
    prepare(sql) {
      const q = toPg(sql);
      return {
        async run(...p) { await queryFn(q, norm(p)); return {}; },
        async get(...p) { const r = await queryFn(q, norm(p)); return r.rows[0]; },
        async all(...p) { const r = await queryFn(q, norm(p)); return r.rows; },
      };
    },
    async close() {},
  };
}

/* ------------------------------------------------------------------ */

export async function openDatabase({ dataDir, databaseUrl, injectedDriver } = {}) {
  let driver;
  if (injectedDriver) {
    driver = injectedDriver;
  } else if (databaseUrl) {
    const { default: pg } = await import('pg');
    pg.types.setTypeParser(20, (v) => Number(v)); // BIGINT -> Number (ms timestamps)
    const pool = new pg.Pool({
      connectionString: databaseUrl,
      max: Number(process.env.PG_POOL_MAX || 5),
      ssl: sslFor(databaseUrl),
      statement_timeout: 15000,
      idleTimeoutMillis: 30000,
    });
    pool.on('error', (e) => console.warn('[chat] pg pool error:', e.message));
    driver = postgresDriver(async (sql, params) => {
      try {
        return await pool.query(sql, params);
      } catch (e) {
        if (process.env.CHAT_DEBUG_SWEEP) console.warn('[chat] pg query failed:', e.message, '|', sql.slice(0, 120));
        throw e;
      }
    });
    driver.close = () => pool.end();
  } else {
    const dir = dataDir || path.join(process.cwd(), 'data');
    fs.mkdirSync(path.join(dir, 'files'), { recursive: true });
    driver = sqliteDriver(path.join(dir, 'chat.db'));
  }
  await driver.exec(SCHEMA[driver.kind]);
  if (driver.kind === 'sqlite') await migrateSqlite(driver);
  else await migratePostgres(driver);
  return driver;
}

function sslFor(url) {
  if (/sslmode=disable/.test(url)) return false;
  if (/localhost|127\.0\.0\.1/.test(url)) return false;
  return { rejectUnauthorized: false };
}

export const now = () => Date.now();

let seqCounter = 0;
/** Strictly increasing message order without relying on wall-clock ties. */
export function nextSeq() {
  seqCounter = (seqCounter + 1) % 1000;
  return Date.now() * 1000 + seqCounter;
}
