// db.js — storage layer with two drivers behind one async interface:
//
//   sqlite  : local file (default, zero setup, great for dev and for a VPS)
//   postgres: any Postgres URL (Neon/Supabase free tiers), used when the host
//             has no persistent disk — which is every free web host.
//
// Either way the schema stores only ciphertext plus routing metadata.
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const SCHEMA = {
  sqlite: `
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      display_name TEXT NOT NULL,
      pw_hash TEXT NOT NULL,
      pw_salt TEXT NOT NULL,
      identity_pub TEXT NOT NULL,
      sign_pub TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS conversations (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      name TEXT,
      epoch INTEGER NOT NULL DEFAULT 1,
      created_by TEXT,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS conversation_members (
      conv_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      joined_at INTEGER NOT NULL,
      last_read_at INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (conv_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS messages (
      id TEXT PRIMARY KEY,
      seq INTEGER NOT NULL,
      conv_id TEXT NOT NULL,
      sender_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      header TEXT NOT NULL,
      iv TEXT,
      ct BLOB,
      sig TEXT,
      created_at INTEGER NOT NULL,
      expires_at INTEGER,
      burned INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages (conv_id, seq);
    CREATE TABLE IF NOT EXISTS receipts (
      message_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      ts INTEGER NOT NULL,
      PRIMARY KEY (message_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS files (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      conv_id TEXT,
      size INTEGER NOT NULL,
      sha256 TEXT,
      data BLOB,
      created_at INTEGER NOT NULL,
      expires_at INTEGER
    );
  `,
  postgres: `
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      display_name TEXT NOT NULL,
      pw_hash TEXT NOT NULL,
      pw_salt TEXT NOT NULL,
      identity_pub TEXT NOT NULL,
      sign_pub TEXT NOT NULL,
      created_at BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      created_at BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS conversations (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      name TEXT,
      epoch INTEGER NOT NULL DEFAULT 1,
      created_by TEXT,
      created_at BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS conversation_members (
      conv_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      joined_at BIGINT NOT NULL,
      last_read_at BIGINT NOT NULL DEFAULT 0,
      PRIMARY KEY (conv_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS messages (
      id TEXT PRIMARY KEY,
      seq BIGINT NOT NULL,
      conv_id TEXT NOT NULL,
      sender_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      header TEXT NOT NULL,
      iv TEXT,
      ct BYTEA,
      sig TEXT,
      created_at BIGINT NOT NULL,
      expires_at BIGINT,
      burned INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages (conv_id, seq);
    CREATE TABLE IF NOT EXISTS receipts (
      message_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      ts BIGINT NOT NULL,
      PRIMARY KEY (message_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS files (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      conv_id TEXT,
      size INTEGER NOT NULL,
      sha256 TEXT,
      data BYTEA,
      created_at BIGINT NOT NULL,
      expires_at BIGINT
    );
  `,
};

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
