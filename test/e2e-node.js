/*
 * e2e-node.js — headless proof that the protocol and the server work.
 *
 * Two independent clients (each with its own keys, its own ratchet state and
 * its own view of the world) talk to the real server over HTTP, then the test
 * opens the real SQLite file and shows what the server actually stored.
 *
 * Run:  node --experimental-sqlite test/e2e-node.js
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import * as C from '../public/crypto.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, '..');
const BASE = process.env.CHAT_URL || 'http://127.0.0.1:4173';
const DATA_DIR = process.env.CHAT_DATA_DIR || path.join(ROOT, 'data');

let pass = 0;
let fail = 0;
function check(name, ok, extra = '') {
  if (ok) { pass++; console.log(`  ✅ ${name}`); }
  else { fail++; console.log(`  ❌ ${name} ${extra}`); }
}
const aadString = (convId, header, iv, ct) => `${convId}|${header.dh}|${header.n}|${header.pn}|${iv}|${ct}`;
const directConvId = (a, b) => 'd_' + [a, b].sort().join('_');

class Client {
  constructor(name) {
    this.name = name;
    this.token = null;
    this.me = null;
    this.identity = null;
    this.sessions = new Map();
    this.groups = new Map();
    this.inbox = [];
    this.seen = new Set();
    this.decrypted = [];
  }

  async api(p, { method = 'GET', body, raw } = {}) {
    const headers = {};
    if (this.token) headers.authorization = 'Bearer ' + this.token;
    if (body !== undefined && !raw) headers['content-type'] = 'application/json';
    const res = await fetch(BASE + p, {
      method,
      headers,
      body: body === undefined ? undefined : raw ? body : JSON.stringify(body),
    });
    const ct = res.headers.get('content-type') || '';
    if (!res.ok) {
      const text = ct.includes('json') ? JSON.stringify(await res.json()) : await res.text();
      throw new Error(`${method} ${p} -> ${res.status} ${text}`);
    }
    return ct.includes('json') ? res.json() : res;
  }

  async register(emailOrHandle, displayName) {
    this.identity = await C.generateIdentity();
    const email = String(emailOrHandle).includes('@') ? emailOrHandle : `${emailOrHandle}@test.local`;
    const res = await this.api('/api/register', {
      method: 'POST',
      body: {
        email,
        password: 'test-password-123',
        displayName,
        identityPub: this.identity.dhPub,
        signPub: this.identity.signPub,
      },
    });
    this.email = email;
    this.token = res.token;
    this.me = res.user;
    this.owner = !!res.owner;
    return this;
  }

  async login(email, password) {
    const res = await this.api('/api/login', { method: 'POST', body: { email, password } });
    this.token = res.token;
    this.me = res.user;
    return res;
  }

  async users() { return (await this.api('/api/users')).users; }

  async openDirect(peerId) {
    const { conversation } = await this.api('/api/conversations/direct', { method: 'POST', body: { peerId } });
    return conversation;
  }

  async session(peer) {
    if (this.sessions.has(peer.id)) return this.sessions.get(peer.id);
    if (this.me.id < peer.id) {
      const st = await C.initiatorSession({
        selfId: this.me.id,
        peerId: peer.id,
        identityPrivKey: this.identity.dhPrivateKey,
        peerIdentityPub: peer.identityPub,
      });
      this.sessions.set(peer.id, st);
      await this.openDirect(peer.id);
      await this.api('/api/messages', {
        method: 'POST',
        body: {
          convId: directConvId(this.me.id, peer.id),
          kind: 'session-init',
          header: { eph: st.initEphPub, identityPub: this.identity.dhPub, signPub: this.identity.signPub },
        },
      });
      return st;
    }
    await this.openDirect(peer.id);
    await this.api('/api/messages', {
      method: 'POST',
      body: { convId: directConvId(this.me.id, peer.id), kind: 'session-request', header: {} },
    });
    // the peer answers with the init; pick it up before giving up
    await this.sync(directConvId(this.me.id, peer.id));
    return this.sessions.get(peer.id) || null;
  }

  async sendDirect(peer, convId, payload) {
    const st = await this.session(peer);
    if (!st) throw new Error('no session yet');
    const enc = await C.encryptMessage(st, convId, payload);
    this.sessions.set(peer.id, enc.state);
    const sig = await C.signMessage(this.identity.signPrivateKey, C.enc(aadString(convId, enc.header, enc.iv, enc.ct)));
    const { message } = await this.api('/api/messages', {
      method: 'POST',
      body: { convId, kind: 'text', header: enc.header, iv: enc.iv, ct: enc.ct, sig, ttlMs: payload.ttl || 0 },
    });
    return message;
  }

  /* ---------- groups ---------- */
  async groupState(gid) {
    if (!this.groups.has(gid)) this.groups.set(gid, { epoch: 1, own: null, peers: {} });
    return this.groups.get(gid);
  }

  async distributeKey(conv, gs, epoch) {
    for (const m of conv.members) {
      if (m.id === this.me.id) continue;
      const st = await this.session(m);
      if (!st) continue;
      const convId = directConvId(this.me.id, m.id);
      const enc = await C.encryptMessage(st, convId, { t: 'senderkey', gid: conv.id, epoch, key: gs.own.key });
      this.sessions.set(m.id, enc.state);
      const sig = await C.signMessage(this.identity.signPrivateKey, C.enc(aadString(convId, enc.header, enc.iv, enc.ct)));
      await this.api('/api/messages', { method: 'POST', body: { convId, kind: 'text', header: enc.header, iv: enc.iv, ct: enc.ct, sig } });
    }
  }

  async sendGroup(conv, payload) {
    const gs = await this.groupState(conv.id);
    const epoch = conv.epoch || 1;
    if (!gs.own || gs.own.epoch !== epoch) {
      gs.own = { epoch, key: C.newSenderKey(), idx: 0 };
      gs.epoch = epoch;
      await this.distributeKey(conv, gs, epoch);
    }
    const idx = gs.own.idx++;
    const { iv, ct } = await C.encryptGroupMessage(gs.own.key, conv.id, epoch, idx, payload);
    const { message } = await this.api('/api/messages', {
      method: 'POST',
      body: { convId: conv.id, kind: 'group', header: { epoch, idx }, iv, ct, ttlMs: payload.ttl || 0 },
    });
    return message;
  }

  /* ---------- receiving ---------- */
  async sync(convId, convType = 'direct') {
    const { messages } = await this.api('/api/messages?convId=' + encodeURIComponent(convId));
    const out = [];
    for (const m of messages) {
      if (this.seen.has(m.id)) continue;
      if (m.senderId === this.me.id) { this.seen.add(m.id); continue; }
      this.seen.add(m.id);
      if (m.kind === 'session-init') { await this.onInit(m); continue; }
      if (m.kind === 'session-request') { await this.onRequest(m); continue; }
      try {
        let payload;
        if (m.kind === 'group') {
          const gs = await this.groupState(convId);
          const k = gs.peers[`${m.senderId}|${m.header.epoch}`];
          if (!k) { out.push({ message: m, error: 'no group key yet' }); continue; }
          payload = await C.decryptGroupMessage(k.key, convId, m.header.epoch, m.header.idx, m.iv, m.ct);
        } else {
          const st = this.sessions.get(m.senderId);
          if (!st) { out.push({ message: m, error: 'no session yet' }); continue; }
          if (m.sig) {
            const peer = (await this.users()).find((u) => u.id === m.senderId);
            const ok = await C.verifyMessage(peer.signPub, m.sig, C.enc(aadString(m.convId, m.header, m.iv, m.ct)));
            if (!ok) { out.push({ message: m, error: 'bad signature' }); continue; }
          }
          const r = await C.decryptMessage(st, m.convId, m);
          this.sessions.set(m.senderId, r.state);
          payload = r.payload;
        }
        if (payload.t === 'senderkey') {
          const gs = await this.groupState(payload.gid);
          gs.peers[`${m.senderId}|${payload.epoch}`] = { key: payload.key };
          if (payload.epoch > gs.epoch) gs.epoch = payload.epoch;
          continue;
        }
        this.decrypted.push({ message: m, payload });
        out.push({ message: m, payload });
      } catch (e) {
        out.push({ message: m, error: e.message });
      }
    }
    return out;
  }

  async onInit(m) {
    if (this.sessions.has(m.senderId)) return;
    const peer = (await this.users()).find((u) => u.id === m.senderId);
    const st = await C.responderSession({
      selfId: this.me.id,
      peerId: m.senderId,
      identityPrivKey: this.identity.dhPrivateKey,
      peerIdentityPub: peer.identityPub,
      peerEphPub: m.header.eph,
    });
    this.sessions.set(m.senderId, st);
  }

  async onRequest(m) {
    if (this.me.id >= m.senderId) return;
    const peer = (await this.users()).find((u) => u.id === m.senderId);
    const st = await C.initiatorSession({
      selfId: this.me.id,
      peerId: m.senderId,
      identityPrivKey: this.identity.dhPrivateKey,
      peerIdentityPub: peer.identityPub,
    });
    this.sessions.set(m.senderId, st);
    await this.api('/api/messages', {
      method: 'POST',
      body: {
        convId: m.convId,
        kind: 'session-init',
        header: { eph: st.initEphPub, identityPub: this.identity.dhPub, signPub: this.identity.signPub },
      },
    });
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Establish a ratchet in both directions, whichever id is smaller. */
async function pair(a, b) {
  const conv = await a.openDirect(b.me.id);
  const [small, big] = a.me.id < b.me.id ? [a, b] : [b, a];
  const smallPeer = (await small.users()).find((u) => u.id === big.me.id);
  await small.session(smallPeer);
  for (let i = 0; i < 4; i++) {
    await big.sync(conv.id);
    await small.sync(conv.id);
    if (small.sessions.has(big.me.id) && big.sessions.has(small.me.id)) break;
  }
  return conv;
}

/* ------------------------------------------------------------------ */

async function main() {
  const tag = crypto.randomBytes(3).toString('hex');
  console.log('\n=== DARK — اختبار الطرف للطرف ===\n');

  const saad = await new Client('سعد').register('saad_' + tag, 'سعد');
  const nour = await new Client('نور').register('nour_' + tag, 'نور');
  const karim = await new Client('كريم').register('karim_' + tag, 'كريم');
  console.log(`حسابات: ${saad.me.displayName}, ${nour.me.displayName}, ${karim.me.displayName}\n`);

  /* ---------- 1. direct message ---------- */
  const nourPub = (await saad.users()).find((u) => u.id === nour.me.id);
  const conv = await pair(saad, nour);
  const secretText = 'السلام عليكم يا نور، الرسالة دي متشفّرة على جهازي ومحدش يقراها غيرك.';
  const m1 = await saad.sendDirect(nourPub, conv.id, { t: 'text', text: secretText, at: Date.now() });

  await nour.sync(conv.id);
  const first = nour.decrypted.find((g) => g.payload && g.payload.text === secretText);
  check('رسالة من سعد لنور اتفكّت عند نور', !!first, JSON.stringify(nour.decrypted.map((d) => d.error)));

  /* ---------- 1b. sealed message: delivery with no handshake ---------- */
  const sealedText = 'رسالة مختومة توصل من غير أي مصافحة مفاتيح';
  const rawConv = (await saad.api('/api/conversations/direct', { method: 'POST', body: { peerId: karim.me.id } })).conversation;
  const sealedEnv = await C.sealMessage({
    identityPrivKey: saad.identity.dhPrivateKey,
    peerIdentityPub: karim.identity.dhPub,
    convId: rawConv.id,
    payload: { t: 'text', text: sealedText, at: Date.now() },
  });
  const sealSig = await C.signMessage(saad.identity.signPrivateKey, C.sealAad(rawConv.id, sealedEnv.header.epk));
  const sealedRes = await saad.api('/api/messages', {
    method: 'POST',
    body: { convId: rawConv.id, kind: 'sealed', header: sealedEnv.header, iv: sealedEnv.iv, ct: sealedEnv.ct, sig: sealSig },
  });
  check('رسالة مختومة اتبعتت من غير أي مصافحة', !!sealedRes.message && sealedRes.message.kind === 'sealed');
  const opened = await C.openSealed({
    identityPrivKey: karim.identity.dhPrivateKey,
    convId: rawConv.id,
    header: sealedEnv.header,
    iv: sealedEnv.iv,
    ct: sealedEnv.ct,
  });
  check('الطرف التاني فكّها بمفتاحه من غير ما يكون فاتح التطبيق', opened && opened.text === sealedText);
  const sealedSigOk = await C.verifyMessage(saad.identity.signPub, sealedRes.message.sig, C.sealAad(rawConv.id, sealedRes.message.header.epk));
  check('توقيع الرسالة المختومة صحيح', sealedSigOk);
  let strangerOpened = false;
  try {
    await C.openSealed({
      identityPrivKey: nour.identity.dhPrivateKey,
      convId: rawConv.id,
      header: sealedEnv.header,
      iv: sealedEnv.iv,
      ct: sealedEnv.ct,
    });
    strangerOpened = true;
  } catch { /* expected */ }
  check('مستخدم تاني مش قادر يفتح الرسالة المختومة', !strangerOpened);

  /* ---------- 2. reply ---------- */
  const saadPub = (await nour.users()).find((u) => u.id === saad.me.id);
  await nour.sendDirect(saadPub, conv.id, { t: 'text', text: 'وعليكم السلام يا سعد، وصلتني واضحة.', at: Date.now() });
  await saad.sync(conv.id);
  const reply = saad.decrypted.find((g) => g.payload && g.payload.text && g.payload.text.includes('وصلتني'));
  check('رد نور وصل لسعد', !!reply, JSON.stringify(saad.decrypted.map((d) => d.error)));

  /* ---------- 3. many messages / ratchet ---------- */
  let ratchetOk = true;
  for (let i = 1; i <= 12; i++) {
    await saad.sendDirect(nourPub, conv.id, { t: 'text', text: `رسالة رقم ${i}`, at: Date.now() });
    if (i % 4 === 0) {
      const batch = await nour.sync(conv.id);
      for (const b of batch) if (b.error) ratchetOk = false;
    }
    if (i % 3 === 0) {
      await nour.sendDirect(saadPub, conv.id, { t: 'text', text: `تمام ${i}`, at: Date.now() });
      await saad.sync(conv.id);
    }
  }
  check('12 رسالة متتابعة مع تبديل المفاتيح (ratchet) اتفكّت كلها', ratchetOk);

  /* ---------- 4. tampering is rejected ---------- */
  const tamperMsg = await saad.sendDirect(nourPub, conv.id, { t: 'text', text: 'رسالة هتتعدل في السيرفر', at: Date.now() });
  const nourSession = nour.sessions.get(saad.me.id);
  let tamperRejected = false;
  try {
    await C.decryptMessage(nourSession, conv.id, { header: tamperMsg.header, iv: tamperMsg.iv, ct: tamperMsg.ct.slice(0, -8) + 'AAAAAAA=' });
  } catch {
    tamperRejected = true;
  }
  check('التلاعب في النص المشفّر بيتم رفضه (AES-GCM auth)', tamperRejected);
  await nour.sync(conv.id);

  /* ---------- 5. signature ---------- */
  const sigOk = await C.verifyMessage(
    saad.identity.signPub, m1.sig, C.enc(aadString(conv.id, m1.header, m1.iv, m1.ct)),
  );
  check('توقيع المرسل صحيح', sigOk);

  /* ---------- 6. file (image) ---------- */
  const fakeImage = crypto.randomBytes(64 * 1024);
  const fenc = await C.encryptFile(new Uint8Array(fakeImage));
  const up = await fetch(`${BASE}/api/files?convId=${encodeURIComponent(conv.id)}`, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + saad.token },
    body: C.ub64(fenc.ctB64),
  }).then(async (r) => { const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error('upload failed: ' + r.status + ' ' + JSON.stringify(j)); return j; });
  await saad.sendDirect(nourPub, conv.id, {
    t: 'file', fileId: up.id, key: fenc.keyB64, iv: fenc.iv, name: 'screenshot.png', mime: 'image/png', size: fakeImage.length, at: Date.now(),
  });
  await nour.sync(conv.id);
  const fileMsg = nour.decrypted.find((g) => g.payload && g.payload.t === 'file');
  let fileOk = false;
  if (fileMsg) {
    const fr = await fetch(`${BASE}/api/files/${fileMsg.payload.fileId}`, {
      headers: { authorization: 'Bearer ' + nour.token },
    });
    if (!fr.ok) throw new Error('download failed: ' + fr.status);
    const raw = new Uint8Array(await fr.arrayBuffer());
    const plain = await C.decryptFile(fileMsg.payload.key, fileMsg.payload.iv, C.b64(raw));
    fileOk = Buffer.compare(Buffer.from(plain), fakeImage) === 0;
  }
  check('ملف 64KB اتشفّر واترفع واتفك عند نور بايت ببايت', fileOk);

  /* ---------- 6b. رسالة صوتية ---------- */
  const fakeVoice = crypto.randomBytes(24 * 1024);
  const venc = await C.encryptFile(new Uint8Array(fakeVoice));
  const vup = await fetch(`${BASE}/api/files?convId=${encodeURIComponent(conv.id)}`, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + saad.token },
    body: C.ub64(venc.ctB64),
  }).then(async (r) => { const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error('voice upload failed: ' + r.status); return j; });
  await saad.sendDirect(nourPub, conv.id, {
    t: 'voice', fileId: vup.id, key: venc.keyB64, iv: venc.iv, mime: 'audio/webm', size: fakeVoice.length, dur: 7, at: Date.now(),
  });
  await nour.sync(conv.id);
  const voiceMsg = nour.decrypted.find((g) => g.payload && g.payload.t === 'voice');
  let voiceOk = false;
  if (voiceMsg) {
    const fr = await fetch(`${BASE}/api/files/${voiceMsg.payload.fileId}`, { headers: { authorization: 'Bearer ' + nour.token } });
    const raw = new Uint8Array(await fr.arrayBuffer());
    const plain = await C.decryptFile(voiceMsg.payload.key, voiceMsg.payload.iv, C.b64(raw));
    voiceOk = Buffer.compare(Buffer.from(plain), fakeVoice) === 0;
  }
  check('رسالة صوتية اتشفّرت واترفعت واتفكت بايت ببايت', voiceOk);

  /* ---------- 7. group chat ---------- */
  await pair(saad, karim);
  const { conversation: group } = await saad.api('/api/groups', {
    method: 'POST',
    body: { name: 'أصحابي', memberIds: [nour.me.id, karim.me.id] },
  });
  const groupText = 'أهلاً بيكم في المجموعة المشفّرة';
  await saad.sendGroup(group, { t: 'text', text: groupText, at: Date.now() });
  await nour.sync(directConvId(nour.me.id, saad.me.id)); // pick up the sender key
  await karim.sync(directConvId(karim.me.id, saad.me.id));
  await nour.sync(group.id, 'group');
  await karim.sync(group.id, 'group');
  const nourGroup = nour.decrypted.find((g) => g.payload && g.payload.text === groupText);
  const karimGroup = karim.decrypted.find((g) => g.payload && g.payload.text === groupText);
  check('رسالة المجموعة وصلت لنور', !!nourGroup, JSON.stringify(nour.decrypted.map((d) => d.error)));
  check('رسالة المجموعة وصلت لكريم', !!karimGroup, JSON.stringify(karim.decrypted.map((d) => d.error)));

  /* ---------- 8. new member cannot read old messages ---------- */
  const late = await new Client('متأخر').register('late_' + tag, 'متأخر');
  await saad.api(`/api/groups/${group.id}/members`, { method: 'POST', body: { userId: late.me.id } });
  const lateMsgs = await late.sync(group.id, 'group');
  const lateRead = lateMsgs.find((g) => g.payload && g.payload.text === groupText);
  check('العضو الجديد مش قادر يقرأ الرسائل القديمة', !lateRead);

  /* ---------- 9. read receipts ---------- */
  const { messages: convMsgs } = await nour.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  const fromSaad = convMsgs.filter((m) => m.senderId === saad.me.id).map((m) => m.id);
  await nour.api('/api/read', { method: 'POST', body: { convId: conv.id, messageIds: fromSaad.slice(-3) } });
  const afterRead = await saad.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  const readSet = new Set(afterRead.receipts.filter((r) => r.user_id === nour.me.id).map((r) => r.message_id));
  check('إشعار القراءة اتسجل', fromSaad.slice(-3).every((id) => readSet.has(id)));

  /* ---------- 10. self destruct ---------- */
  await saad.sendDirect(nourPub, conv.id, { t: 'text', text: 'الرسالة دي هتتمسح بعد 3 ثواني', at: Date.now(), ttl: 3000 });
  await nour.sync(conv.id);
  const ttlMsg = nour.decrypted.find((g) => g.payload && g.payload.text && g.payload.text.includes('هتتمسح'));
  check('رسالة مؤقتة وصلت', !!ttlMsg);
  await sleep(9000); // the sweeper ticks every 3s; give it a couple of chances
  const after = await nour.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  check('السيرفر مسح الرسالة المؤقتة بعد انتهاء وقتها', !after.messages.some((m) => m.id === (ttlMsg && ttlMsg.message.id)));

  /* ---------- 9f. الحالات (24 ساعة) ---------- */
  const statusPayload = { t: 'text', text: 'حالة تجريبية ' + tag, bg: 'g1', at: Date.now() };
  const items = [];
  for (const peer of [nour, karim]) {
    const env = await C.sealMessage({
      identityPrivKey: saad.identity.dhPrivateKey,
      peerIdentityPub: peer.identity.pub || (await saad.users()).find((u) => u.id === peer.me.id).identityPub,
      convId: 'status',
      payload: statusPayload,
    });
    items.push({ userId: peer.me.id, header: env.header, iv: env.iv, ct: env.ct });
  }
  const st = await saad.api('/api/statuses', { method: 'POST', body: { kind: 'text', bg: 'g1', items } });
  check('الحالة اتحفظت للطرفين', !!st.id && st.expiresAt > Date.now());
  const nourStatuses = await nour.api('/api/statuses');
  const saadStatus = nourStatuses.others.find((a) => a.id === saad.me.id);
  check('نور شايف حالة سعد', !!saadStatus && saadStatus.items.length >= 1);
  const firstItem = saadStatus.items[0];
  const statusPlain = await C.openSealed({
    identityPrivKey: nour.identity.dhPrivateKey,
    convId: 'status',
    header: firstItem.header,
    iv: firstItem.iv,
    ct: firstItem.ct,
  });
  check('نور قادر يفك تشفير الحالة', statusPlain.text === statusPayload.text, JSON.stringify(statusPlain).slice(0, 80));
  await nour.api(`/api/statuses/${st.id}/view`, { method: 'POST', body: {} });
  const saadStatuses = await saad.api('/api/statuses');
  const views = saadStatuses.mineViews.find((m) => m.id === st.id);
  check('المشاهدة اتسجلت عند صاحب الحالة', !!views && views.views.some((v) => v.userId === nour.me.id));
  let statusForeignDelete = false;
  try { await nour.api(`/api/statuses/${st.id}`, { method: 'DELETE' }); } catch (e) { statusForeignDelete = /403|404/.test(e.message); }
  check('مش مسموح لحد تاني يحذف الحالة', statusForeignDelete);
  await saad.api(`/api/statuses/${st.id}`, { method: 'DELETE' });
  const afterDelete = await nour.api('/api/statuses');
  check('الحالة اتشالت', !afterDelete.others.some((a) => a.id === saad.me.id && a.items.some((i) => i.id === st.id)));

  /* ---------- 9e. قوائم البث ---------- */
  const bl = await saad.api('/api/broadcasts', { method: 'POST', body: { name: 'قائمة الصحاب', memberIds: [nour.me.id, karim.me.id] } });
  check('قائمة بث اتعملت بعضوين', bl.list.members.length === 2, JSON.stringify(bl.list.members.map((m) => m.displayName)));
  const bls = await saad.api('/api/broadcasts');
  check('القوائم بترجع لصاحبها', bls.lists.length === 1 && bls.lists[0].id === bl.list.id);
  const nourLists = await nour.api('/api/broadcasts');
  check('القوائم مش ظاهرة لحد تاني', nourLists.lists.length === 0);
  let foreignDelete = false;
  try { await nour.api('/api/broadcasts/' + bl.list.id, { method: 'DELETE' }); } catch (e) { foreignDelete = /404|403/.test(e.message); }
  check('مش مسموح لحد تاني يحذف القائمة', foreignDelete);
  await saad.api('/api/broadcasts/' + bl.list.id + '/members', { method: 'POST', body: { userId: karim.me.id, remove: true } });
  const bl2 = (await saad.api('/api/broadcasts')).lists.find((l) => l.id === bl.list.id);
  check('عضو اتشال من القائمة', bl2.members.length === 1);

  /* ---------- 9d. مشرفين المجموعة ---------- */
  const g = await saad.api('/api/groups', { method: 'POST', body: { name: 'مجموعة إدارة ' + tag, memberIds: [nour.me.id, karim.me.id] } });
  const gid = g.conversation.id;
  const gView = await saad.api('/api/conversations');
  const gv = gView.conversations.find((c) => c.id === gid);
  check('اللي عمل المجموعة بقى مشرف', gv.myRole === 'admin' && gv.members.find((m) => m.id === saad.me.id).role === 'admin');
  check('الأعضاء التانيين عاديين', gv.members.find((m) => m.id === nour.me.id).role === 'member');

  const extra = await new Client('إضافي').register(`extra_${tag}@test.local`, 'إضافي');
  let memberAdd = false;
  try { await nour.api(`/api/groups/${gid}/members`, { method: 'POST', body: { userId: extra.me.id } }); } catch (e) { memberAdd = /403/.test(e.message); }
  check('العضو العادي مش قادر يضيف حد للمجموعة', memberAdd);

  await saad.api(`/api/groups/${gid}/admins`, { method: 'POST', body: { userId: nour.me.id, admin: true } });
  const gv2 = (await saad.api('/api/conversations')).conversations.find((c) => c.id === gid);
  check('المشرف يقدر يرقّي عضو لمشرف', gv2.members.find((m) => m.id === nour.me.id).role === 'admin');

  await saad.api(`/api/groups/${gid}/remove`, { method: 'POST', body: { userId: karim.me.id } });
  const gv3 = (await saad.api('/api/conversations')).conversations.find((c) => c.id === gid);
  check('المشرف يقدر يشيل عضو', !gv3.members.some((m) => m.id === karim.me.id));

  let selfDemote = false;
  try {
    await saad.api(`/api/groups/${gid}/admins`, { method: 'POST', body: { userId: saad.me.id, admin: false } });
    await nour.api(`/api/groups/${gid}/admins`, { method: 'POST', body: { userId: nour.me.id, admin: false } });
  } catch (e) { selfDemote = /400|403/.test(e.message); }
  check('مش ممكن تتنازل عن آخر مشرف', selfDemote);

  /* ---------- 9c. نسخة احتياطية للمفاتيح ---------- */
  const idA = await C.generateIdentity();
  check('المفاتيح الجديدة قابلة للتصدير', !!idA.dhPriv && !!idA.signPriv);
  const bundle = {
    v: 1,
    identity: { dhPriv: idA.dhPriv, signPriv: idA.signPriv, dhPub: idA.dhPub, signPub: idA.signPub },
    sessions: [['p1', { root: 'abc' }]],
    groups: [['g1', { epoch: 1 }]],
  };
  const encBackup = await C.encryptBackup(bundle, 'passphrase-123');
  const backAgain = await C.decryptBackup(encBackup, 'passphrase-123');
  check('النسخة بتتفك بنفس كلمة السر', backAgain.identity.dhPub === idA.dhPub && backAgain.sessions[0][1].root === 'abc');
  let wrongPass = false;
  try { await C.decryptBackup(encBackup, 'wrong-passphrase'); } catch { wrongPass = true; }
  check('كلمة سر غلط مش بتفتح النسخة', wrongPass);
  const restoredId = await C.importIdentityFromBackup(backAgain.identity);
  const testSig = await C.signMessage(restoredId.signPrivateKey, C.enc('hello'));
  check('المفاتيح المسترجعة بتوقّع ويتحقق منها', await C.verifyMessage(idA.signPub, testSig, C.enc('hello')));

  /* ---------- 9b. حذف الرسائل والمسح والأرشفة ---------- */
  const delText = 'رسالة هتتحذف للجميع ' + tag;
  await saad.sendDirect(nourPub, conv.id, { t: 'text', text: delText, at: Date.now() });
  await nour.sync(conv.id);
  const delMsg = nour.decrypted.find((g) => g.payload && g.payload.text === delText);
  check('رسالة الحذف وصلت للطرف التاني', !!delMsg);

  let strangerDelete = false;
  try {
    await nour.api(`/api/messages/${delMsg.message.id}/delete`, { method: 'POST', body: { scope: 'all' } });
  } catch (e) { strangerDelete = /403/.test(e.message); }
  check('مش مسموح للطرف التاني يحذف رسالة مش بتاعته للجميع', strangerDelete);

  await saad.api(`/api/messages/${delMsg.message.id}/delete`, { method: 'POST', body: { scope: 'all' } });
  const saadAfterDel = await saad.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  const nourAfterDel = await nour.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  const sRow = saadAfterDel.messages.find((m) => m.id === delMsg.message.id);
  const nRow = nourAfterDel.messages.find((m) => m.id === delMsg.message.id);
  check('بعد الحذف للجميع السيرفر بيرجّع علامة محذوفة', !!(sRow && sRow.deleted && !sRow.ct), JSON.stringify(sRow && { d: sRow.deleted, ct: sRow.ct }));
  check('الطرف التاني بيشوف نفس العلامة (مش النص)', !!(nRow && nRow.deleted && !nRow.ct));
  const delAgain = await nour.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  check('الرسالة المحذوفة مش بترجع في catch-up', !!(delAgain.messages.find((m) => m.id === delMsg.message.id) || {}).deleted);

  const mineText = 'دي هتتحذف من عند سعد بس ' + tag;
  await nour.sendDirect(saadPub, conv.id, { t: 'text', text: mineText, at: Date.now() });
  await saad.sync(conv.id);
  const mineMsg = saad.decrypted.find((g) => g.payload && g.payload.text === mineText);
  check('الرسالة التانية وصلت لسعد', !!mineMsg);
  await saad.api(`/api/messages/${mineMsg.message.id}/delete`, { method: 'POST', body: { scope: 'me' } });
  const saadMine = await saad.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  const nourMine = await nour.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  check('الحذف من عندي بيشيلها من سعد', !saadMine.messages.some((m) => m.id === mineMsg.message.id));
  check('الحذف من عندي بيسيب نسخة الطرف التاني زي ما هي', nourMine.messages.some((m) => m.id === mineMsg.message.id && m.ct));
  const saadMineAgain = await saad.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  check('المحذوفة من عندي مش بترجع بعد إعادة التحميل', !saadMineAgain.messages.some((m) => m.id === mineMsg.message.id));

  await nour.api(`/api/conversations/${conv.id}/state`, { method: 'POST', body: { pinned: true, mutedUntil: -1, wallpaper: 'g3' } });
  const nourConvs = await nour.api('/api/conversations');
  const nourView = nourConvs.conversations.find((c) => c.id === conv.id);
  check('التثبيت والكتم والخلفية اتحفظوا للمستخدم', nourView.pinned === true && nourView.mutedUntil === -1 && nourView.wallpaper === 'g3', JSON.stringify({ p: nourView.pinned, m: nourView.mutedUntil, w: nourView.wallpaper }));
  const saadConvs = await saad.api('/api/conversations');
  const saadView = saadConvs.conversations.find((c) => c.id === conv.id);
  check('حالة سعد مش اتأثرت بحالة نور', saadView.pinned === false && saadView.wallpaper === null);

  await saad.api(`/api/messages/${mineMsg.message.id}/star`, { method: 'POST', body: { on: true } });
  const nourStar = await nour.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  check('النجمة خاصة بصاحبها', nourStar.messages.every((m) => m.starred !== true));

  const infoText = 'رسالة للمعلومات ' + tag;
  await saad.sendDirect(nourPub, conv.id, { t: 'text', text: infoText, at: Date.now() });
  await nour.sync(conv.id);
  const infoMsg = nour.decrypted.find((g) => g.payload && g.payload.text === infoText);
  await nour.api('/api/read', { method: 'POST', body: { convId: conv.id, messageIds: [infoMsg.message.id] } });
  const info = await saad.api(`/api/messages/${infoMsg.message.id}/info`);
  check('معلومات الرسالة بترجّع الأعضاء ووقت القراءة', info.members.length >= 1 && info.members.some((m) => m.id === nour.me.id && m.readAt), JSON.stringify(info.members));

  await nour.api(`/api/conversations/${conv.id}/clear`, { method: 'POST', body: {} });
  const nourCleared = await nour.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  const saadStill = await saad.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  check('مسح المحادثة بيفضيها عند اللي مسح', nourCleared.messages.length === 0, String(nourCleared.messages.length));
  check('مسح المحادثة مبيأثرش على الطرف التاني', saadStill.messages.length > 0, String(saadStill.messages.length));
  const nourClearedAgain = await nour.api('/api/messages?convId=' + encodeURIComponent(conv.id));
  check('المحادثة الممسوحة بتفضل ممسوحة بعد إعادة التحميل', nourClearedAgain.messages.length === 0);

  /* ---------- 12. المالك ولوحة التحكم ---------- */
  let claimRefused = '';
  try {
    await new Client('طامع').register(`claim_${tag}@test.local`, 'admin1');
  } catch (e) { claimRefused = e.message; }
  check('التسجيل باسم admin1 مرفوض — التسجيل العام مش بيدّي ملكية', /admin1|409/.test(claimRefused), claimRefused);

  const ownerEmail = process.env.OWNER_EMAIL;
  if (!ownerEmail) throw new Error('OWNER_EMAIL must be set for the owner tests');
  const owner = await new Client('المالك').register(ownerEmail, 'المالك');
  check('الحساب اللي إيميله OWNER_EMAIL بقى مالك عند أول طلب', owner.me.role === 'owner', JSON.stringify(owner.me));

  let renameRefused = false;
  try { await nour.api('/api/me/profile', { method: 'POST', body: { displayName: 'admin1' } }); } catch { renameRefused = true; }
  check('تغيير الاسم الظاهر لـ admin1 مرفوض', renameRefused);

  let forbidden = false;
  try { await nour.api('/api/admin/overview'); } catch (e) { forbidden = /403/.test(e.message); }
  check('عضو عادي مش قادر يفتح لوحة المالك', forbidden);

  const overview = await owner.api('/api/admin/overview');
  check('لوحة المالك بتقرأ أرقام التطبيق', overview.users >= 5 && overview.messages > 0, JSON.stringify({ users: overview.users, messages: overview.messages }));
  check('اللوحة مش بتعرض محتوى رسايل', !JSON.stringify(overview).includes(secretText));

  await owner.api(`/api/admin/users/${karim.me.id}/ban`, { method: 'POST', body: { banned: true } });
  let bannedLogin = false;
  try { await new Client('x').login(karim.email, 'test-password-123'); } catch (e) { bannedLogin = /403/.test(e.message); }
  check('حساب موقوف مش بيقدر يدخل', bannedLogin);
  let bannedApi = false;
  try { await karim.api('/api/conversations'); } catch (e) { bannedApi = /401|403/.test(e.message); }
  check('جلسات الحساب الموقوف اتقفلت', bannedApi);
  await owner.api(`/api/admin/users/${karim.me.id}/ban`, { method: 'POST', body: { banned: false } });
  const karimBack = await new Client('كريم').login(karim.email, 'test-password-123');
  check('فك الإيقاف بيرجّع الدخول', !!karimBack.token);

  const saved = await owner.api('/api/admin/settings', { method: 'POST', body: { announcement: 'نسخة تجريبية للأصحاب', maxFileMb: 5 } });
  check('إعدادات التطبيق بتتحفظ', saved.settings.announcement === 'نسخة تجريبية للأصحاب' && saved.settings.maxFileMb === 5, JSON.stringify(saved.settings));
  const cfg = await fetch(BASE + '/api/config').then((r) => r.json());
  check('الإعلان بيوصل لشاشة الدخول', cfg.announcement === 'نسخة تجريبية للأصحاب');

  await owner.api('/api/admin/settings', { method: 'POST', body: { registrationOpen: false } });
  let closed = false;
  try { await new Client('مقفول').register(`closed_${tag}@test.local`, 'مقفول'); } catch (e) { closed = /403/.test(e.message); }
  check('قفل التسجيل بيمنع حسابات جديدة', closed);
  await owner.api('/api/admin/settings', { method: 'POST', body: { registrationOpen: true, announcement: '' } });

  let selfBan = false;
  try { await owner.api(`/api/admin/users/${owner.me.id}/ban`, { method: 'POST', body: { banned: true } }); } catch (e) { selfBan = /403/.test(e.message); }
  check('المالك مش ممكن يوقف نفسه', selfBan);

  const adminLog = await owner.api('/api/admin/log');
  check('عمليات المالك بتتسجل في السجل', adminLog.log.length >= 4, String(adminLog.log.length));

  /* ---------- 11. database inspection ---------- */
  console.log('\n=== اللي السيرفر خزّنه فعلاً في قاعدة البيانات ===\n');
  if (process.env.CHAT_STORAGE === 'postgres') {
    const { default: pg } = await import('pg');
    const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    pg.types.setTypeParser(20, Number);
    const q = await pool.query("SELECT id, conv_id, kind, header, encode(ct,'hex') AS hex, octet_length(ct) AS len FROM messages WHERE ct IS NOT NULL ORDER BY seq LIMIT 4");
    for (const r of q.rows) {
      console.log(`  id: ${r.id}`);
      console.log(`  kind: ${r.kind}  header: ${String(r.header).slice(0, 80)}`);
      console.log(`  ct (hex): ${String(r.hex).slice(0, 64)}…  (${r.len} بايت)`);
      console.log('  ---');
    }
    const all = await pool.query('SELECT ct FROM messages WHERE ct IS NOT NULL');
    const blob = all.rows.map((r) => Buffer.from(r.ct)).reduce((a, b) => Buffer.concat([a, b]), Buffer.alloc(0));
    const needles = [secretText, 'رسالة رقم 5', 'وعليكم السلام يا سعد', groupText];
    const found = needles.filter((n) => blob.includes(Buffer.from(n, 'utf8')));
    check('مفيش أي نص واضح في Postgres', found.length === 0, JSON.stringify(found));
    const cnt = await pool.query('SELECT COUNT(*)::int AS n, COALESCE(SUM(octet_length(ct)),0)::int AS bytes FROM messages WHERE ct IS NOT NULL');
    console.log(`\n  ${cnt.rows[0].n} رسالة مشفّرة، ${cnt.rows[0].bytes} بايت ciphertext في Postgres.`);
    await pool.end();
    console.log(`\n=== النتيجة: ${pass} ناجح، ${fail} فاشل ===\n`);
    if (fail) process.exitCode = 1;
    return;
  }
  const db = new DatabaseSync(path.join(DATA_DIR, 'chat.db'));
  const rows = db.prepare('SELECT id, conv_id, sender_id, kind, header, iv, ct, created_at FROM messages ORDER BY created_at LIMIT 4').all();
  for (const r of rows) {
    const ct = r.ct ? Buffer.from(r.ct) : Buffer.alloc(0);
    console.log(`  id: ${r.id}`);
    console.log(`  conv: ${r.conv_id.slice(0, 28)}…  kind: ${r.kind}`);
    console.log(`  header: ${String(r.header).slice(0, 90)}`);
    console.log(`  ct (hex): ${ct.subarray(0, 32).toString('hex')}…  (${ct.length} بايت)`);
    console.log(`  ct (base64): ${ct.toString('base64').slice(0, 60)}…`);
    console.log('  ---');
  }

  const dbBytes = fs.readFileSync(path.join(DATA_DIR, 'chat.db'));
  const walPath = path.join(DATA_DIR, 'chat.db-wal');
  const walBytes = fs.existsSync(walPath) ? fs.readFileSync(walPath) : Buffer.alloc(0);
  const needles = [secretText, 'رسالة رقم 5', 'وعليكم السلام يا سعد', groupText, 'الرسالة دي هتتمسح'];
  const found = needles.filter((n) => dbBytes.includes(Buffer.from(n, 'utf8')) || walBytes.includes(Buffer.from(n, 'utf8')));
  check('مفيش أي نص واضح في ملف قاعدة البيانات ولا في الـ WAL', found.length === 0, JSON.stringify(found));

  const blobs = db.prepare('SELECT COUNT(*) AS n, SUM(LENGTH(ct)) AS bytes FROM messages WHERE ct IS NOT NULL').get();
  console.log(`\n  ${blobs.n} رسالة مشفّرة، مجموع ${blobs.bytes} بايت ciphertext في قاعدة البيانات.`);
  const fileRows = db.prepare('SELECT id, size FROM files').all();
  console.log(`  ${fileRows.length} ملف مشفّر محفوظ على السيرفر (${fileRows.map((f) => f.size).join(', ')} بايت).`);
  db.close();

  console.log(`\n=== النتيجة: ${pass} ناجح، ${fail} فاشل ===\n`);
  if (fail) process.exitCode = 1;
}

main().catch((e) => {
  console.error('TEST CRASH', e);
  process.exitCode = 1;
});
