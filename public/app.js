/*
 * app.js — client logic. Every encryption/decryption call happens here, in the
 * browser. The server only ever receives ciphertext.
 */
import * as C from './crypto.js';

const $ = (sel) => document.querySelector(sel);
const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};

const S = {
  token: localStorage.getItem('sakinah.token') || null,
  me: null,
  identity: null,
  users: [],
  convs: [],
  active: null,
  sessions: new Map(),      // peerId -> ratchet state
  pending: new Map(),       // convId -> messages waiting for a key handshake
  groups: new Map(),        // groupId -> { epoch, own, peers }
  payloads: new Map(),      // messageId -> decrypted payload
  rendered: new Set(),      // messageId
  receipts: new Map(),      // messageId -> Set(userId)
  es: null,
  typingTimer: null,
  lastTypingSent: 0,
};

/* ================= IndexedDB (device-only key store) ================= */

let dbp = null;
function idb() {
  if (dbp) return dbp;
  dbp = new Promise((resolve, reject) => {
    const req = indexedDB.open('sakinah-chat', 2);
    req.onupgradeneeded = () => {
      const db = req.result;
      for (const name of ['keys', 'sessions', 'groups', 'msgs']) {
        if (!db.objectStoreNames.contains(name)) db.createObjectStore(name);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  return dbp;
}

async function idbGet(store, key) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readonly');
    const req = tx.objectStore(store).get(key);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbSet(store, key, value) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readwrite');
    tx.objectStore(store).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

/** Decrypted text never goes to the server; it stays on this device. */
async function cachePayload(msgId, payload) {
  S.payloads.set(msgId, payload);
  if (!payload || payload.retry) return;
  try { await idbSet('msgs', msgId, payload); } catch { /* ignore */ }
}

/* ================= tiny helpers ================= */

function toast(text, isError = false) {
  const node = el('div', 'toast' + (isError ? ' err' : ''), text);
  $('#toasts').append(node);
  setTimeout(() => node.remove(), 4200);
}

const ICON = (name, cls = 'ico') => `<svg class="${cls}"><use href="#i-${name}"/></svg>`;

const fmtTime = (ts) => new Date(ts).toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' });

function initials(name) {
  return (name || '؟').trim().slice(0, 1).toUpperCase();
}

const directConvId = (a, b) => 'd_' + [a, b].sort().join('_');

function aadString(convId, header, iv, ct) {
  return `${convId}|${header.dh}|${header.n}|${header.pn}|${iv}|${ct}`;
}

async function api(path, { method = 'GET', body, raw } = {}) {
  const headers = {};
  if (S.token) headers.authorization = 'Bearer ' + S.token;
  if (body !== undefined && !raw) headers['content-type'] = 'application/json';
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : raw ? body : JSON.stringify(body),
  });
  const ctype = res.headers.get('content-type') || '';
  if (!res.ok) {
    let msg = 'خطأ في الاتصال';
    try { msg = ctype.includes('json') ? (await res.json()).error : await res.text(); } catch { /* ignore */ }
    throw new Error(msg);
  }
  return ctype.includes('json') ? res.json() : res;
}

/* ================= auth ================= */

let authMode = 'login';

for (const tab of document.querySelectorAll('.tab')) {
  tab.addEventListener('click', () => {
    authMode = tab.dataset.mode;
    document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t === tab));
    $('#display-field').hidden = authMode !== 'register';
    $('#auth-submit').textContent = authMode === 'register' ? 'إنشاء الحساب والمفاتيح' : 'دخول';
    $('#auth-error').hidden = true;
  });
}

$('#auth-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = $('#auth-error');
  err.hidden = true;
  $('#auth-submit').disabled = true;
  try {
    const username = $('#username').value.trim();
    const password = $('#password').value;
    if (authMode === 'register') {
      const identity = await C.generateIdentity();
      const res = await api('/api/register', {
        method: 'POST',
        body: {
          username,
          password,
          displayName: $('#displayName').value.trim() || username,
          identityPub: identity.dhPub,
          signPub: identity.signPub,
        },
      });
      await idbSet('keys', 'identity', {
        dhPrivateKey: identity.dhPrivateKey,
        signPrivateKey: identity.signPrivateKey,
        dhPub: identity.dhPub,
        signPub: identity.signPub,
      });
      S.token = res.token;
      localStorage.setItem('sakinah.token', res.token);
    } else {
      const res = await api('/api/login', { method: 'POST', body: { username, password } });
      S.token = res.token;
      localStorage.setItem('sakinah.token', res.token);
    }
    await boot();
  } catch (e2) {
    err.textContent = e2.message;
    err.hidden = false;
  } finally {
    $('#auth-submit').disabled = false;
  }
});

/* ================= boot ================= */

async function boot() {
  const { user } = await api('/api/me');
  S.me = user;

  let identity = await idbGet('keys', 'identity');
  if (!identity) {
    identity = await C.generateIdentity();
    await idbSet('keys', 'identity', {
      dhPrivateKey: identity.dhPrivateKey,
      signPrivateKey: identity.signPrivateKey,
      dhPub: identity.dhPub,
      signPub: identity.signPub,
    });
    // Server had older keys (new device): publish the new ones.
    if (user.identityPub !== identity.dhPub) {
      await api('/api/identity', { method: 'POST', body: { identityPub: identity.dhPub, signPub: identity.signPub } });
      S.me.identityPub = identity.dhPub;
      S.me.signPub = identity.signPub;
      toast('اتولدت مفاتيح جديدة على الجهاز ده، والمحادثات القديمة مش هتتقرأ هنا.');
    }
  }
  S.identity = identity;

  $('#auth').hidden = true;
  $('#app').hidden = false;
  $('#my-name').textContent = S.me.displayName;
  $('#my-handle').textContent = '@' + S.me.username;
  $('#my-avatar').textContent = initials(S.me.displayName);
  if (window.innerWidth <= 820) $('#app').classList.add('show-list');

  connectEvents();
  await refreshConvs();
  await refreshUsers();
}

$('#btn-back').addEventListener('click', () => {
  $('#app').classList.add('show-list');
  S.active = null;
  renderConvList();
});

$('#btn-logout').addEventListener('click', async () => {
  localStorage.removeItem('sakinah.token');
  if (S.es) S.es.close();
  location.reload();
});

/* ================= events (SSE) ================= */

function connectEvents() {
  if (S.es) S.es.close();
  const es = new EventSource('/api/events?token=' + encodeURIComponent(S.token));
  S.es = es;
  es.onmessage = async (ev) => {
    let data;
    try { data = JSON.parse(ev.data); } catch { return; }
    try { await onEvent(data); } catch (e) { console.warn('event error', e); }
  };
  es.onerror = () => { /* EventSource reconnects on its own */ };
}

async function onEvent(data) {
  if (data.type === 'message') {
    const msg = data.message;
    const isActive = !!(S.active && msg.convId === S.active.id);
    // Always decrypt, even in the background: group sender keys and session
    // handshakes arrive as normal messages and must be processed either way.
    await receiveMessage(msg, { render: isActive, silent: !isActive });
    if (!isActive) await refreshConvs();
    return;
  }
  if (data.type === 'conversation') { await refreshConvs(); return; }
  if (data.type === 'receipt') {
    for (const mid of data.messageIds) {
      if (!S.receipts.has(mid)) S.receipts.set(mid, new Set());
      S.receipts.get(mid).add(data.userId);
      const node = document.querySelector(`[data-msg="${mid}"] .tick`);
      if (node) { node.textContent = '✓✓'; node.classList.add('read'); }
    }
    return;
  }
  if (data.type === 'burn') {
    const node = document.querySelector(`[data-msg="${data.messageId}"]`);
    if (node) node.remove();
    S.payloads.delete(data.messageId);
    return;
  }
  if (data.type === 'typing') {
    if (S.active && data.convId === S.active.id && data.userId !== S.me.id) {
      const box = $('#typing');
      box.hidden = false;
      box.textContent = `${data.name} بيكتب…`;
      clearTimeout(S.typingHide);
      S.typingHide = setTimeout(() => { box.hidden = true; }, 3500);
    }
  }
}

/* ================= conversations ================= */

async function refreshConvs() {
  const { conversations } = await api('/api/conversations');
  S.convs = conversations;
  renderConvList();
  if (S.active) {
    const fresh = conversations.find((c) => c.id === S.active.id);
    if (fresh) { S.active = fresh; renderChatHeader(); }
  }
}

function convTitle(conv) {
  if (conv.type === 'group') return conv.name || 'مجموعة';
  const peer = conv.members.find((m) => m.id !== S.me.id);
  return peer ? peer.displayName : 'محادثة';
}

function renderConvList() {
  const list = $('#conv-list');
  list.innerHTML = '';
  if (!S.convs.length) {
    const empty = el('p', 'muted small');
    empty.style.padding = '18px';
    empty.textContent = 'مفيش محادثات لسه. ابدأ واحدة من فوق.';
    list.append(empty);
    return;
  }
  for (const conv of S.convs) {
    const node = el('div', 'conv' + (S.active && S.active.id === conv.id ? ' active' : ''));
    const av = el('div', 'avatar');
    if (conv.type === 'group') av.innerHTML = ICON('users'); else av.textContent = initials(convTitle(conv));
    const body = el('div', 'conv-body');
    const top = el('div', 'conv-top');
    top.append(el('strong', null, convTitle(conv)));
    const last = conv.lastMessageAt ? fmtTime(conv.lastMessageAt) : '';
    top.append(el('span', 'muted small', last));
    body.append(top);
    const preview = el('div', 'conv-preview');
    preview.innerHTML = conv.type === 'group'
      ? `${ICON('users', 'ico sm')} ${conv.members.length} أعضاء`
      : `${ICON('lock', 'ico sm')} رسائل مشفّرة`;
    body.append(preview);
    node.append(av, body);
    if (conv.unread) node.append(el('span', 'badge', String(conv.unread)));
    node.addEventListener('click', () => openConv(conv.id));
    list.append(node);
  }
}

async function refreshUsers() {
  const { users } = await api('/api/users');
  S.users = users;
}

async function openConv(convId) {
  const conv = S.convs.find((c) => c.id === convId) || (await api('/api/conversations')).conversations.find((c) => c.id === convId);
  if (!conv) return;
  S.active = conv;
  $('#app').classList.remove('show-list');
  $('#empty-state').hidden = true;
  $('#chat-inner').hidden = false;
  $('#messages').innerHTML = '';
  $('#typing').hidden = true;
  renderChatHeader();
  renderConvList();

  const { messages, receipts } = await api('/api/messages?convId=' + encodeURIComponent(convId));
  S.receipts.clear();
  for (const r of receipts) {
    if (!S.receipts.has(r.message_id)) S.receipts.set(r.message_id, new Set());
    S.receipts.get(r.message_id).add(r.user_id);
  }
  for (const m of messages) {
    if (!S.payloads.has(m.id)) {
      const cached = await idbGet('msgs', m.id);
      if (cached) S.payloads.set(m.id, cached);
    }
    await receiveMessage(m, { silent: true });
  }
  scrollToBottom();
  await markRead();
}

function renderChatHeader() {
  const conv = S.active;
  if (!conv) return;
  $('#peer-name').textContent = convTitle(conv);
  if (conv.type === 'group') $('#peer-avatar').innerHTML = ICON('users');
  else $('#peer-avatar').textContent = initials(convTitle(conv));
  const peer = conv.members.find((m) => m.id !== S.me.id);
  if (conv.type === 'group') {
    $('#peer-status').textContent = `${conv.members.length} أعضاء · مشفّر · دورة ${conv.epoch}`;
    $('#btn-add-member').hidden = false;
  } else {
    $('#peer-status').textContent = peer ? `@${peer.username} · 🔒 E2EE` : '🔒 E2EE';
    $('#btn-add-member').hidden = true;
  }
}

function scrollToBottom() {
  const box = $('#messages');
  box.scrollTop = box.scrollHeight;
}

/* ================= sessions ================= */

async function getSession(peerId) {
  if (S.sessions.has(peerId)) return S.sessions.get(peerId);
  const st = await idbGet('sessions', 's_' + peerId);
  if (st) { S.sessions.set(peerId, st); return st; }
  return null;
}

async function saveSession(peerId, st) {
  S.sessions.set(peerId, st);
  await idbSet('sessions', 's_' + peerId, st);
}

async function sendControl(convId, kind, header) {
  return api('/api/messages', { method: 'POST', body: { convId, kind, header } });
}

/** Make sure we have a ratchet with this peer; may send the init message. */
async function ensureSession(peer) {
  let st = await getSession(peer.id);
  if (st) return st;

  const convId = directConvId(S.me.id, peer.id);
  if (S.me.id < peer.id) {
    st = await C.initiatorSession({
      selfId: S.me.id,
      peerId: peer.id,
      identityPrivKey: S.identity.dhPrivateKey,
      peerIdentityPub: peer.identityPub,
    });
    await saveSession(peer.id, st);
    await api('/api/conversations/direct', { method: 'POST', body: { peerId: peer.id } });
    await sendControl(convId, 'session-init', {
      eph: st.initEphPub,
      identityPub: S.identity.dhPub,
      signPub: S.identity.signPub,
    });
    return st;
  }
  await api('/api/conversations/direct', { method: 'POST', body: { peerId: peer.id } });
  await sendControl(convId, 'session-request', {});
  return null;
}

/* ================= sending ================= */

const ttlMs = () => Number($('#ttl').value) || 0;

async function currentPeer(conv) {
  const peer = conv.members.find((m) => m.id !== S.me.id);
  if (!peer) throw new Error('محادثة غير صالحة');
  return peer;
}

async function sendEncrypted(conv, payload) {
  if (conv.type === 'group') return sendGroup(conv, payload);
  const peer = await currentPeer(conv);
  const st = await ensureSession(peer);
  if (!st) {
    // No ratchet yet (the other side has to answer). Hold the message and
    // send it the moment the key handshake lands.
    if (!S.pending.has(conv.id)) S.pending.set(conv.id, []);
    S.pending.get(conv.id).push(payload);
    toast('بنعمل مفتاح التشفير… الرسالة هتتبعت لوحدها');
    return null;
  }
  const enc = await C.encryptMessage(st, conv.id, payload);
  await saveSession(peer.id, enc.state);
  const sig = await C.signMessage(S.identity.signPrivateKey, C.enc(aadString(conv.id, enc.header, enc.iv, enc.ct)));
  const res = await api('/api/messages', {
    method: 'POST',
    body: {
      convId: conv.id,
      kind: payload.t === 'file' ? 'file' : 'text',
      header: enc.header,
      iv: enc.iv,
      ct: enc.ct,
      sig,
      ttlMs: payload.ttl || 0,
    },
  });
  await cachePayload(res.message.id, payload);
  renderMessage(res.message, payload);
  scrollToBottom();
  return res.message;
}

async function sendTextMessage() {
  const input = $('#message-input');
  const text = input.value.trim();
  if (!text || !S.active) return;
  input.value = '';
  input.style.height = 'auto';
  const payload = { t: 'text', text, at: Date.now(), burn: $('#burn').checked, ttl: ttlMs() };
  try {
    await sendEncrypted(S.active, payload);
    await markRead();
  } catch (e) {
    toast(e.message, true);
  }
}

$('#btn-send').addEventListener('click', sendTextMessage);
$('#message-input').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendTextMessage(); }
});
$('#message-input').addEventListener('input', () => {
  const t = $('#message-input');
  t.style.height = 'auto';
  t.style.height = Math.min(t.scrollHeight, 140) + 'px';
  if (!S.active) return;
  const now = Date.now();
  if (now - S.lastTypingSent > 2500) {
    S.lastTypingSent = now;
    api('/api/typing', { method: 'POST', body: { convId: S.active.id } }).catch(() => {});
  }
});

/* ---------- group sender keys ---------- */

async function groupState(groupId) {
  if (S.groups.has(groupId)) return S.groups.get(groupId);
  const st = (await idbGet('groups', 'g_' + groupId)) || { epoch: 1, own: null, peers: {} };
  S.groups.set(groupId, st);
  return st;
}

async function saveGroup(groupId, st) {
  S.groups.set(groupId, st);
  await idbSet('groups', 'g_' + groupId, st);
}

async function distributeOwnKey(conv, gs, epoch) {
  const payloadBase = { t: 'senderkey', gid: conv.id, epoch, key: gs.own.key };
  for (const member of conv.members) {
    if (member.id === S.me.id) continue;
    try {
      const st = await ensureSession(member);
      if (!st) continue; // the other side will request it
      const convId = directConvId(S.me.id, member.id);
      const enc = await C.encryptMessage(st, convId, payloadBase);
      await saveSession(member.id, enc.state);
      const sig = await C.signMessage(S.identity.signPrivateKey, C.enc(aadString(convId, enc.header, enc.iv, enc.ct)));
      await api('/api/messages', {
        method: 'POST',
        body: { convId, kind: 'text', header: enc.header, iv: enc.iv, ct: enc.ct, sig },
      });
    } catch (e) {
      console.warn('key distribution failed for', member.id, e);
    }
  }
}

async function sendGroup(conv, payload) {
  const gs = await groupState(conv.id);
  const epoch = conv.epoch || gs.epoch || 1;
  if (!gs.own || gs.own.epoch !== epoch) {
    gs.own = { epoch, key: C.newSenderKey(), idx: 0 };
    gs.epoch = epoch;
    await saveGroup(conv.id, gs);
    await distributeOwnKey(conv, gs, epoch);
  }
  const idx = gs.own.idx++;
  await saveGroup(conv.id, gs);
  const { iv, ct } = await C.encryptGroupMessage(gs.own.key, conv.id, epoch, idx, payload);
  const res = await api('/api/messages', {
    method: 'POST',
    body: {
      convId: conv.id,
      kind: 'group',
      header: { epoch, idx },
      iv,
      ct,
      ttlMs: payload.ttl || 0,
    },
  });
  await cachePayload(res.message.id, payload);
  renderMessage(res.message, payload);
  scrollToBottom();
  return res.message;
}

/* ================= receiving ================= */

async function receiveMessage(msg, opts = {}) {
  if (msg.kind === 'session-init') return onSessionInit(msg);
  // eslint-disable-next-line no-unused-vars
  if (msg.kind === 'session-request') return onSessionRequest(msg);
  if (S.rendered.has(msg.id)) return;

  let payload = S.payloads.get(msg.id);
  if (!payload) {
    try {
      payload = await decryptIncoming(msg);
    } catch (e) {
      console.warn('decrypt failed', msg.id, e && e.message);
      payload = { t: 'error', text: 'تعذر فك التشفير', reason: e && e.message, retry: true };
    }
  }
  if (payload && payload.t === 'senderkey') {
    await onSenderKey(msg, payload);
    return;
  }
  await cachePayload(msg.id, payload);
  if (opts.render !== false) renderMessage(msg, payload);
  if (!opts.silent) {
    scrollToBottom();
    if (S.active && msg.convId === S.active.id) await markRead();
  }
  if (payload && payload.burn && msg.senderId !== S.me.id && S.active && msg.convId === S.active.id) {
    setTimeout(async () => {
      try { await api(`/api/messages/${msg.id}/burn`, { method: 'POST' }); } catch { /* ignore */ }
      const node = document.querySelector(`[data-msg="${msg.id}"]`);
      if (node) node.remove();
    }, 6000);
  }
}

async function decryptIncoming(msg) {
  if (S.active && S.active.type === 'group' && msg.kind === 'group') {
    return decryptGroup(msg);
  }
  const peerId = msg.senderId;
  let st = await getSession(peerId);
  if (!st) {
    const peer = await findUser(peerId);
    if (peer && S.me.id < peerId) {
      st = await C.initiatorSession({
        selfId: S.me.id,
        peerId,
        identityPrivKey: S.identity.dhPrivateKey,
        peerIdentityPub: peer.identityPub,
      });
      await saveSession(peerId, st);
      await sendControl(directConvId(S.me.id, peerId), 'session-init', {
        eph: st.initEphPub,
        identityPub: S.identity.dhPub,
        signPub: S.identity.signPub,
      });
    } else {
      await sendControl(directConvId(S.me.id, peerId), 'session-request', {});
      throw new Error('لسه مفيش مفتاح للطرف ده');
    }
  }
  if (msg.sig) {
    const peer = await findUser(peerId);
    const ok = await C.verifyMessage(peer.signPub, msg.sig, C.enc(aadString(msg.convId, msg.header, msg.iv, msg.ct)));
    if (!ok) throw new Error('التوقيع مش صحيح');
  }
  const { state: next, payload } = await C.decryptMessage(st, msg.convId, msg);
  await saveSession(peerId, next);
  return payload;
}

async function decryptGroup(msg) {
  const gs = await groupState(msg.convId);
  const key = gs.peers[`${msg.senderId}|${msg.header.epoch}`];
  if (!key) {
    requestGroupKey(msg);
    throw new Error('مفتاح المجموعة لسه مجاش');
  }
  return C.decryptGroupMessage(key.key, msg.convId, msg.header.epoch, msg.header.idx, msg.iv, msg.ct);
}

const keyRequests = new Set();
async function requestGroupKey(msg) {
  const k = `${msg.convId}|${msg.header.epoch}|${msg.senderId}`;
  if (keyRequests.has(k)) return;
  keyRequests.add(k);
  try {
    const peer = await findUser(msg.senderId);
    if (!peer) return;
    const st = await ensureSession(peer);
    if (!st) return;
    const convId = directConvId(S.me.id, peer.id);
    const enc = await C.encryptMessage(st, convId, { t: 'keyrequest', gid: msg.convId, epoch: msg.header.epoch });
    await saveSession(peer.id, enc.state);
    const sig = await C.signMessage(S.identity.signPrivateKey, C.enc(aadString(convId, enc.header, enc.iv, enc.ct)));
    await api('/api/messages', { method: 'POST', body: { convId, kind: 'text', header: enc.header, iv: enc.iv, ct: enc.ct, sig } });
  } catch (e) {
    console.warn('key request failed', e);
  }
}

function clearFailed(convId) {
  for (const [mid, payload] of [...S.payloads.entries()]) {
    if (payload && payload.retry) {
      S.payloads.delete(mid);
      S.rendered.delete(mid);
      const node = document.querySelector(`[data-msg="${mid}"]`);
      if (node) node.remove();
    }
  }
}

async function onSessionInit(msg) {
  const peerId = msg.senderId;
  const existing = await getSession(peerId);
  if (existing) return;
  const peer = await findUser(peerId);
  if (!peer) return;
  const st = await C.responderSession({
    selfId: S.me.id,
    peerId,
    identityPrivKey: S.identity.dhPrivateKey,
    peerIdentityPub: peer.identityPub,
    peerEphPub: msg.header.eph,
  });
  await saveSession(peerId, st);
  const convId = msg.convId;
  // Send anything the user typed while we were waiting for the key.
  const queued = S.pending.get(convId) || [];
  S.pending.delete(convId);
  const targetConv = S.convs.find((c) => c.id === convId);
  for (const payload of queued) {
    try { if (targetConv) await sendEncrypted(targetConv, payload); } catch (e) { console.warn(e); }
  }
  // Decrypt anything that arrived before the init (server order is by time).
  clearFailed(convId);
  const { messages } = await api('/api/messages?convId=' + encodeURIComponent(convId));
  for (const m of messages) {
    if (m.id !== msg.id && (m.kind === 'text' || m.kind === 'file') && !S.rendered.has(m.id)) {
      await receiveMessage(m);
    }
  }
}

async function onSessionRequest(msg) {
  const peerId = msg.senderId;
  const peer = await findUser(peerId);
  if (!peer) return;
  const existing = await getSession(peerId);
  if (existing) {
    await sendControl(msg.convId, 'session-init', {
      eph: existing.initEphPub || existing.dhSelfPub,
      identityPub: S.identity.dhPub,
      signPub: S.identity.signPub,
    });
    return;
  }
  if (S.me.id < peerId) {
    const st = await C.initiatorSession({
      selfId: S.me.id,
      peerId,
      identityPrivKey: S.identity.dhPrivateKey,
      peerIdentityPub: peer.identityPub,
    });
    await saveSession(peerId, st);
    await sendControl(msg.convId, 'session-init', {
      eph: st.initEphPub,
      identityPub: S.identity.dhPub,
      signPub: S.identity.signPub,
    });
  }
}

async function onSenderKey(msg, payload) {
  const gs = await groupState(payload.gid);
  gs.peers[`${payload.senderId || msg.senderId}|${payload.epoch}`] = { key: payload.key };
  if (payload.epoch > (gs.epoch || 1)) {
    gs.epoch = payload.epoch;
    if (!gs.own || gs.own.epoch !== payload.epoch) {
      gs.own = { epoch: payload.epoch, key: C.newSenderKey(), idx: 0 };
      await saveGroup(payload.gid, gs);
      const conv = S.convs.find((c) => c.id === payload.gid);
      if (conv) await distributeOwnKey(conv, gs, payload.epoch);
    }
  }
  await saveGroup(payload.gid, gs);
  // Retry messages that were waiting for this key.
  clearFailed(payload.gid);
  const conv = S.convs.find((c) => c.id === payload.gid);
  if (conv && S.active && S.active.id === conv.id) {
    const { messages } = await api('/api/messages?convId=' + encodeURIComponent(conv.id));
    for (const m of messages) if (!S.rendered.has(m.id)) await receiveMessage(m);
  }
}

async function findUser(id) {
  if (!S.users.length) await refreshUsers();
  return S.users.find((u) => u.id === id) || null;
}

/* ================= rendering ================= */

function renderMessage(msg, payload) {
  if (S.rendered.has(msg.id)) return;
  const mine = msg.senderId === S.me.id;
  const node = el('div', 'msg ' + (mine ? 'mine' : 'theirs'));
  node.dataset.msg = msg.id;

  const isGroup = S.active && S.active.type === 'group' && msg.convId === S.active.id;
  if (isGroup && !mine) {
    const author = S.active.members.find((m) => m.id === msg.senderId);
    node.append(el('div', 'who', author ? author.displayName : 'عضو'));
  }

  const bubble = el('div', 'bubble');
  if (!payload || payload.t === 'error') {
    bubble.classList.add('cipher-note');
    bubble.textContent = 'رسالة مشفّرة — ' + (payload ? payload.text : 'مستنية المفتاح');
  } else if (payload.t === 'text') {
    bubble.textContent = payload.text;
  } else if (payload.t === 'file') {
    bubble.append(renderFile(payload));
  } else {
    bubble.textContent = '—';
  }
  node.append(bubble);

  const meta = el('div', 'msg-meta');
  meta.append(el('span', null, fmtTime(msg.createdAt)));
  if (mine) {
    const tick = el('span', 'tick', '✓');
    if (S.receipts.get(msg.id) && S.receipts.get(msg.id).size) { tick.textContent = '✓✓'; tick.classList.add('read'); }
    meta.append(tick);
  }
  if (msg.expiresAt) {
    const timer = el('span', 'tick');
    timer.innerHTML = ICON('clock');
    meta.append(timer);
    const tickDown = () => {
      const left = msg.expiresAt - Date.now();
      if (left <= 0) { node.remove(); clearInterval(iv); return; }
      timer.innerHTML = ICON('clock') + ' ' + Math.ceil(left / 1000) + 'ث';
    };
    const iv = setInterval(tickDown, 1000);
    tickDown();
  }
  if (payload && payload.burn) {
    const burnIcon = el('span', 'tick');
    burnIcon.innerHTML = ICON('flame');
    meta.append(burnIcon);
  }
  node.append(meta);

  $('#messages').append(node);
  S.rendered.add(msg.id);
}

function renderFile(payload) {
  const wrap = el('div');
  const size = payload.size > 1024 * 1024
    ? (payload.size / 1024 / 1024).toFixed(1) + ' MB'
    : Math.max(1, Math.round(payload.size / 1024)) + ' KB';

  const load = async () => {
    const res = await fetch('/api/files/' + payload.fileId, { headers: { authorization: 'Bearer ' + S.token } });
    const bytes = new Uint8Array(await res.arrayBuffer());
    return C.decryptFile(payload.key, payload.iv, C.b64(bytes));
  };

  if ((payload.mime || '').startsWith('image/')) {
    const img = el('img');
    img.alt = payload.name || 'صورة مشفّرة';
    img.title = 'اضغط للتحميل';
    img.addEventListener('click', async () => {
      const plain = await load();
      const url = URL.createObjectURL(new Blob([plain], { type: payload.mime }));
      const a = el('a');
      a.href = url; a.download = payload.name || 'image';
      a.click();
    });
    load().then((plain) => {
      img.src = URL.createObjectURL(new Blob([plain], { type: payload.mime }));
    }).catch(() => { img.alt = 'تعذر فك تشفير الصورة'; });
    wrap.append(img);
  } else {
    const card = el('a', 'file-card');
    card.href = '#';
    const fileIcon = el('span');
    fileIcon.innerHTML = ICON('file');
    card.append(fileIcon);
    const info = el('div');
    info.append(el('div', 'fname', payload.name || 'ملف'));
    info.append(el('div', 'muted small', size + ' · مشفّر'));
    card.append(info);
    card.addEventListener('click', async (e) => {
      e.preventDefault();
      const plain = await load();
      const url = URL.createObjectURL(new Blob([plain], { type: payload.mime || 'application/octet-stream' }));
      const a = el('a');
      a.href = url; a.download = payload.name || 'file';
      a.click();
    });
    wrap.append(card);
  }
  return wrap;
}

async function markRead() {
  if (!S.active) return;
  const ids = [...document.querySelectorAll('.msg.theirs')]
    .map((n) => n.dataset.msg)
    .filter(Boolean);
  if (!ids.length) return;
  try {
    await api('/api/read', { method: 'POST', body: { convId: S.active.id, messageIds: ids } });
  } catch { /* ignore */ }
}

/* ================= files ================= */

$('#btn-attach').addEventListener('click', () => $('#file-input').click());
$('#file-input').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  e.target.value = '';
  if (!file || !S.active) return;
  try {
    toast('بنتشفّر الملف…');
    const bytes = new Uint8Array(await file.arrayBuffer());
    const enc = await C.encryptFile(bytes);
    const ctBytes = C.ub64(enc.ctB64);
    const ttl = ttlMs();
    const { id } = await api(`/api/files?convId=${encodeURIComponent(S.active.id)}&ttlMs=${ttl}`, {
      method: 'POST',
      raw: ctBytes,
      body: ctBytes,
    });
    await sendEncrypted(S.active, {
      t: 'file',
      fileId: id,
      key: enc.keyB64,
      iv: enc.iv,
      name: file.name,
      mime: file.type,
      size: bytes.length,
      at: Date.now(),
      burn: $('#burn').checked,
      ttl,
    });
  } catch (err) {
    toast(err.message, true);
  }
});

/* ================= modals ================= */

function openModal(build) {
  const body = $('#modal-body');
  body.innerHTML = '';
  build(body);
  $('#modal').hidden = false;
}
function closeModal() { $('#modal').hidden = true; }
$('#modal').addEventListener('click', (e) => { if (e.target.id === 'modal') closeModal(); });

$('#btn-new-chat').addEventListener('click', async () => {
  await refreshUsers();
  openModal((body) => {
    body.append(el('h3', null, 'محادثة جديدة'));
    body.append(el('p', 'sub', 'اختار شخص. أول رسالة بتولّد مفتاح تشفير خاص بيكم لوحدكم.'));
    if (!S.users.length) body.append(el('p', 'muted', 'مفيش مستخدمين تانيين مسجلين لسه.'));
    for (const u of S.users) {
      const row = el('div', 'user-row');
      row.append(el('div', 'avatar', initials(u.displayName)));
      const info = el('div');
      info.append(el('div', null, u.displayName));
      info.append(el('div', 'muted small', '@' + u.username));
      row.append(info);
      row.addEventListener('click', async () => {
        const { conversation } = await api('/api/conversations/direct', { method: 'POST', body: { peerId: u.id } });
        closeModal();
        await refreshConvs();
        await openConv(conversation.id);
      });
      body.append(row);
    }
  });
});

$('#btn-new-group').addEventListener('click', async () => {
  await refreshUsers();
  const chosen = new Set();
  openModal((body) => {
    body.append(el('h3', null, 'مجموعة جديدة'));
    body.append(el('p', 'sub', 'كل عضو بياخد مفتاح خاص بيه؛ السيرفر مش شايف ولا مفتاح.'));
    const nameField = el('label', 'field');
    nameField.append(el('span', null, 'اسم المجموعة'));
    const nameInput = el('input');
    nameInput.type = 'text';
    nameInput.placeholder = 'أصحابي';
    nameField.append(nameInput);
    body.append(nameField);
    for (const u of S.users) {
      const row = el('div', 'user-row');
      row.append(el('div', 'avatar', initials(u.displayName)));
      row.append(el('div', null, u.displayName));
      row.addEventListener('click', () => {
        if (chosen.has(u.id)) { chosen.delete(u.id); row.classList.remove('selected'); }
        else { chosen.add(u.id); row.classList.add('selected'); }
      });
      body.append(row);
    }
    const go = el('button', 'btn primary full', 'إنشاء');
    go.addEventListener('click', async () => {
      if (!chosen.size) { toast('اختار عضو واحد على الأقل', true); return; }
      const { conversation } = await api('/api/groups', {
        method: 'POST',
        body: { name: nameInput.value.trim() || 'مجموعة', memberIds: [...chosen] },
      });
      closeModal();
      await refreshConvs();
      await openConv(conversation.id);
    });
    body.append(go);
  });
});

$('#btn-add-member').addEventListener('click', async () => {
  if (!S.active || S.active.type !== 'group') return;
  await refreshUsers();
  const inGroup = new Set(S.active.members.map((m) => m.id));
  openModal((body) => {
    body.append(el('h3', null, 'إضافة عضو'));
    body.append(el('p', 'sub', 'العضو الجديد بياخد دورة مفاتيح جديدة، فمش هيقرأ أي رسالة قديمة.'));
    for (const u of S.users.filter((x) => !inGroup.has(x.id))) {
      const row = el('div', 'user-row');
      row.append(el('div', 'avatar', initials(u.displayName)));
      row.append(el('div', null, u.displayName));
      row.addEventListener('click', async () => {
        await api(`/api/groups/${S.active.id}/members`, { method: 'POST', body: { userId: u.id } });
        closeModal();
        await refreshConvs();
        await openConv(S.active.id);
        toast('اتضاف، والمفاتيح اتجددت');
      });
      body.append(row);
    }
  });
});

$('#btn-fingerprint').addEventListener('click', async () => {
  if (!S.active) return;
  if (S.active.type === 'group') {
    openModal((body) => {
      body.append(el('h3', null, 'أعضاء المجموعة'));
      for (const m of S.active.members) {
        const row = el('div', 'user-row');
        row.append(el('div', 'avatar', initials(m.displayName)));
        row.append(el('div', null, m.displayName));
        body.append(row);
      }
      body.append(el('p', 'sub', 'دورة المفاتيح الحالية: ' + S.active.epoch));
    });
    return;
  }
  const peer = await currentPeer(S.active);
  const sn = await C.safetyNumber(S.identity.dhPub, peer.identityPub);
  openModal((body) => {
    body.append(el('h3', null, 'رقم الأمان'));
    body.append(el('p', 'sub', 'قارن الرقم ده مع ' + peer.displayName + ' بصوت أو وش لوش. لو نفس الرقم، مفيش حد في النص.'));
    body.append(el('div', 'fingerprint', sn));
    const fp = el('p', 'muted small');
    fp.append(document.createTextNode('بصمة مفتاحك: '));
    const fpCode = el('span', null, S.identity.dhPub.slice(0, 24) + '…');
    fpCode.dir = 'ltr';
    fp.append(fpCode);
    body.append(fp);
    const close = el('button', 'btn full', 'تمام');
    close.addEventListener('click', closeModal);
    body.append(close);
  });
});

$('#btn-identity').addEventListener('click', async () => {
  const sn = await C.safetyNumber(S.identity.dhPub, S.me.identityPub);
  openModal((body) => {
    body.append(el('h3', null, 'مفاتيحك'));
    body.append(el('p', 'sub', 'المفاتيح الخاصة بتتولد على الجهاز ده وبتفضل عليه. السيرفر عنده المفاتيح العامة بس.'));
    body.append(el('div', 'fingerprint', sn));
    const dev = el('p', 'muted small');
    dev.append(document.createTextNode('معرّف الجهاز: '));
    const devCode = el('span', null, S.identity.dhPub.slice(0, 40) + '…');
    devCode.dir = 'ltr';
    dev.append(devCode);
    body.append(dev);
    const close = el('button', 'btn full', 'تمام');
    close.addEventListener('click', closeModal);
    body.append(close);
  });
});

/* ================= start ================= */

(async () => {
  if (!S.token) return;
  try { await boot(); } catch { localStorage.removeItem('sakinah.token'); }
})();

// expose a little surface for the automated browser test
window.__sakinah = { state: S, sendTextMessage, openConv };
