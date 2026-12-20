/*
 * e2e-browser.mjs — drives the real UI in two separate Chrome profiles, the way
 * two people on two devices would use it, and saves screenshots.
 *
 * Run:  node test/e2e-browser.mjs
 */
import puppeteer from 'puppeteer-core';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const BASE = process.env.CHAT_URL || 'http://127.0.0.1:4173';
const ROOT = process.env.CHAT_ROOT || '/downloads/sakinah-chat';
const SHOTS = path.join(ROOT, 'screenshots');
const DATA_DIR = process.env.CHAT_DATA_DIR || path.join(ROOT, 'data');
fs.mkdirSync(SHOTS, { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tag = crypto.randomBytes(2).toString('hex');

const browser = await puppeteer.launch({
  executablePath: '/usr/bin/google-chrome',
  headless: 'new',
  args: ['--no-sandbox', '--disable-dev-shm-usage', '--font-render-hinting=none'],
});

async function newClient(name, username, display) {
  const ctx = await browser.createBrowserContext();
  const page = await ctx.newPage();
  await page.setViewport({ width: 1280, height: 800, deviceScaleFactor: 1 });
  page.on('console', (m) => { if (m.type() === 'error') console.log(`  [${name} console] ${m.text()}`); });
  page.on('pageerror', (e) => console.log(`  [${name} pageerror] ${e.message}`));
  await page.goto(BASE, { waitUntil: 'networkidle0' });
  await page.click('.tab[data-mode="register"]');
  await page.type('#username', username);
  await page.type('#displayName', display);
  await page.type('#password', 'test-password-123');
  await page.click('#auth-submit');
  await page.waitForSelector('#app:not([hidden])', { timeout: 15000 });
  return { ctx, page, name };
}

async function shot(page, file) {
  await page.screenshot({ path: path.join(SHOTS, file) });
  console.log('  📸', file);
}

try {
  console.log('\n=== اختبار المتصفح: عميلين حقيقيين ===\n');
  const saad = await newClient('سعد', 'saad_ui_' + tag, 'سعد');
  const nour = await newClient('نور', 'nour_ui_' + tag, 'نور');
  await shot(saad.page, '01-login-home.png');

  // سعد يبدأ محادثة مع نور
  await saad.page.click('#btn-new-chat');
  await saad.page.waitForSelector('.modal .user-row');
  const rows = await saad.page.$$('.modal .user-row');
  for (const r of rows) {
    const text = await r.evaluate((n) => n.textContent);
    if (text.includes('نور')) { await r.click(); break; }
  }
  await saad.page.waitForSelector('#chat-inner:not([hidden])');
  await saad.page.type('#message-input', 'السلام عليكم يا نور، دي أول رسالة مشفّرة من المتصفح.');
  await saad.page.click('#btn-send');
  await saad.page.waitForFunction(() => document.querySelectorAll('.msg.mine').length >= 1, { timeout: 15000 });
  await shot(saad.page, '02-saad-sent.png');

  // نور تفتح المحادثة
  await nour.page.waitForFunction(() => document.querySelectorAll('.conv').length >= 1, { timeout: 15000 });
  await nour.page.click('.conv');
  await nour.page.waitForSelector('#chat-inner:not([hidden])');
  await nour.page.waitForFunction(
    () => [...document.querySelectorAll('.msg .bubble')].some((b) => b.textContent.includes('أول رسالة مشفّرة')),
    { timeout: 20000 },
  );
  await shot(nour.page, '03-nour-received.png');

  // نور ترد
  await nour.page.type('#message-input', 'وعليكم السلام يا سعد، وصلتني ومقروّة عندي.');
  await nour.page.click('#btn-send');
  await nour.page.waitForFunction(() => document.querySelectorAll('.msg.mine').length >= 1, { timeout: 15000 });

  // سعد يشوف الرد + علامة القراءة
  await saad.page.waitForFunction(
    () => [...document.querySelectorAll('.msg.theirs .bubble')].some((b) => b.textContent.includes('وصلتني')),
    { timeout: 20000 },
  );
  await sleep(1200);
  await shot(saad.page, '04-saad-reply-and-read.png');

  // صورة: نور تبعت ملف
  const input = await nour.page.$('#file-input');
  await input.uploadFile('/tmp/test-image.png');
  await nour.page.waitForFunction(
    () => !!document.querySelector('.msg.mine img'),
    { timeout: 25000 },
  );
  await saad.page.waitForFunction(
    () => !!document.querySelector('.msg.theirs img'),
    { timeout: 25000 },
  );
  await sleep(800);
  await shot(nour.page, '05-nour-image-sent.png');
  await shot(saad.page, '06-saad-image-received.png');

  // رقم الأمان
  await saad.page.click('#btn-fingerprint');
  await saad.page.waitForSelector('.fingerprint');
  await shot(saad.page, '07-safety-number.png');
  await saad.page.evaluate(() => document.querySelector('#modal-body .btn').click());

  // مجموعة
  await saad.page.click('#btn-new-group');
  await saad.page.waitForSelector('.modal input[type="text"]');
  await saad.page.type('.modal input[type="text"]', 'أصحابي');
  const groupRows = await saad.page.$$('.modal .user-row');
  if (groupRows[0]) await groupRows[0].click();
  const createBtn = await saad.page.$('.modal .btn.primary.full');
  if (createBtn) await createBtn.click();
  await sleep(1500);
  const inGroup = await saad.page.evaluate(() => document.querySelector('#peer-status').textContent);
  if (inGroup && inGroup.includes('أعضاء')) {
    await saad.page.type('#message-input', 'أهلاً بيكم في المجموعة المشفّرة 👋');
    await saad.page.click('#btn-send');
    await sleep(1500);
    await shot(saad.page, '08-group.png');
    console.log('  ✅ المجموعة اتعملت:', inGroup);
  } else {
    console.log('  ⚠️ المجموعة مش اتفتحت');
  }

  // رسالة مؤقتة
  await saad.page.click('.conv');
  await sleep(600);
  await saad.page.select('#ttl', '30000');
  await saad.page.type('#message-input', 'الرسالة دي هتختفي بعد 30 ثانية ⏳');
  await saad.page.click('#btn-send');
  await sleep(1200);
  await shot(saad.page, '09-self-destruct.png');

  await saad.page.select('#ttl', '0');

  // لقطة أخيرة للواجهة كاملة
  await sleep(500);
  await shot(nour.page, '10-nour-final.png');

  // فحص قاعدة البيانات
  const db = new DatabaseSync(path.join(DATA_DIR, 'chat.db'));
  const sample = db.prepare("SELECT kind, ct, LENGTH(ct) AS len FROM messages WHERE ct IS NOT NULL ORDER BY created_at DESC LIMIT 3").all();
  const total = db.prepare('SELECT COUNT(*) AS n FROM messages').get();
  db.close();
  const raw = fs.readFileSync(path.join(DATA_DIR, 'chat.db'));
  const wal = fs.existsSync(path.join(DATA_DIR, 'chat.db.wal')) ? fs.readFileSync(path.join(DATA_DIR, 'chat.db.wal')) : Buffer.alloc(0);
  const plain = 'دي أول رسالة مشفّرة من المتصفح';
  const leaked = raw.includes(Buffer.from(plain, 'utf8')) || wal.includes(Buffer.from(plain, 'utf8'));

  console.log('\n  قاعدة البيانات: ' + total.n + ' رسالة، آخر 3 صفوف:');
  for (const r of sample) console.log(`    ${r.kind}: ${r.len} بايت ciphertext (${Buffer.from(r.ct).subarray(0, 12).toString('hex')}…)`);
  console.log('  نص واضح في ملف القاعدة؟', leaked ? '❌ موجود' : '✅ مفيش');
} finally {
  await browser.close();
}
