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

const TOKEN_KEY = 'dark.token';

const S = {
  token: localStorage.getItem(TOKEN_KEY) || null,
  me: null,
  cfg: { appName: 'DARK', registrationOpen: true, announcement: '', maxFileMb: 8 },
  identity: null,
  users: [],
  convs: [],
  active: null,
  filter: '',
  sessions: new Map(),      // peerId -> ratchet state
  pending: new Map(),       // convId -> messages waiting for a key handshake
  groups: new Map(),        // groupId -> { epoch, own, peers }
  payloads: new Map(),      // messageId -> decrypted payload
  rendered: new Set(),      // messageId
  receipts: new Map(),      // messageId -> Set(userId)
  reactions: new Map(),     // messageId -> Map(emoji -> Set(userId))
  replyTo: null,
  es: null,
  typingTimer: null,
  lastTypingSent: 0,
  unreadTotal: 0,
  searchHits: [],
  searchIndex: -1,
  lastByConv: new Map(),   // convId -> last decrypted payload (for list previews)
  lastDay: null,
  activeDayConv: null,
  starred: new Set(),
  broadcasts: [],
  statuses: { mine: [], mineViews: [], others: [] },
  polls: new Map(),        // pollId -> Map(choiceIndex -> Set(userId))
  archivedOpen: false,
};

/* ================= IndexedDB (device-only key store) ================= */

let dbp = null;
function idb() {
  if (dbp) return dbp;
  dbp = new Promise((resolve, reject) => {
    const req = indexedDB.open('dark-chat', 2);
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

async function idbDel(store, key) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readwrite');
    tx.objectStore(store).delete(key);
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

/* ---------- الوضع الليلي / النهاري ---------- */

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('dark.theme', theme);
  const btn = $('#btn-theme');
  if (btn) btn.innerHTML = ICON(theme === 'dark' ? 'moon' : 'sun');
}
applyTheme(localStorage.getItem('dark.theme') || 'dark');
$('#btn-theme').addEventListener('click', () => {
  const now = document.documentElement.getAttribute('data-theme');
  applyTheme(now === 'dark' ? 'light' : 'dark');
});

const fmtTime = (ts) => new Date(ts).toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' });
const fmtDur = (sec) => `${Math.floor(sec / 60)}:${String(Math.max(0, Math.round(sec) % 60)).padStart(2, '0')}`;

function fmtListTime(ts) {
  const d = new Date(Number(ts));
  const today = new Date();
  if (d.toDateString() === today.toDateString()) return fmtTime(ts);
  const y = new Date(today.getTime() - 86400000);
  if (d.toDateString() === y.toDateString()) return 'أمس';
  return d.toLocaleDateString('ar-EG', { day: '2-digit', month: '2-digit' });
}

function fmtDay(ts) {
  const d = new Date(Number(ts));
  const today = new Date();
  if (d.toDateString() === today.toDateString()) return 'اليوم';
  const y = new Date(today.getTime() - 86400000);
  if (d.toDateString() === y.toDateString()) return 'أمس';
  return d.toLocaleDateString('ar-EG', { weekday: 'long', day: 'numeric', month: 'long' });
}

function emptyRow(text, list) {
  const p = el('p', 'muted small');
  p.style.padding = '22px 16px';
  p.style.textAlign = 'center';
  p.textContent = text;
  list.append(p);
}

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
    $('#password').autocomplete = authMode === 'register' ? 'new-password' : 'current-password';
    $('#auth-error').hidden = true;
  });
}

$('#auth-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = $('#auth-error');
  err.hidden = true;
  $('#auth-submit').disabled = true;
  try {
    const email = $('#email').value.trim();
    const password = $('#password').value;
    if (authMode === 'register') {
      const identity = await C.generateIdentity();
      const res = await api('/api/register', {
        method: 'POST',
        body: {
          email,
          password,
          displayName: $('#displayName').value.trim(),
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
      localStorage.setItem(TOKEN_KEY, res.token);
      if (res.owner) toast('بقيت مالك DARK — لوحة التحكم ظهرت في الشريط الجانبي.');
    } else {
      const res = await api('/api/login', { method: 'POST', body: { email, password } });
      S.token = res.token;
      localStorage.setItem(TOKEN_KEY, res.token);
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
  applyTheme2(localStorage.getItem('dark.accent') || '');
  const { user, config } = await api('/api/me');
  S.me = user;
  if (config) S.cfg = config;

  let identity = await idbGet('keys', 'identity');
  if (!identity) {
    const serverHasKeys = !!user.identityPub;
    if (serverHasKeys) {
      // Opening the account on a surface with no keys: this is the moment old
      // messages can be lost forever, so ask before generating anything.
      const choice = await askNewSurface();
      if (choice === 'restore') {
        const done = await restoreKeysFlow();
        if (done) { location.reload(); return; }
      }
    }
    identity = await C.generateIdentity();
    await saveIdentity(identity);
    if (serverHasKeys && user.identityPub !== identity.dhPub) {
      await api('/api/identity', { method: 'POST', body: { identityPub: identity.dhPub, signPub: identity.signPub } });
      S.me.identityPub = identity.dhPub;
      S.me.signPub = identity.signPub;
    }
  }
  S.identity = identity;
  S.keysBackupable = !!identity.dhPriv;

  $('#auth').hidden = true;
  $('#app').hidden = false;
  paintMe();
  $('#btn-admin').hidden = S.me.role !== 'owner';
  showAnnouncement(S.cfg.announcement);
  if (window.innerWidth <= 820) $('#app').classList.add('show-list');

  connectEvents();
  await refreshConvs();
  await refreshUsers();
  await refreshBroadcasts();
  await refreshStatuses();
  // Land straight in the newest conversation instead of an empty middle screen.
  syncComposerButtons();
  if (S.convs.length && window.innerWidth > 820) await openConv(S.convs[0].id);
  setInterval(() => { refreshUsers().catch(() => {}); }, 45000);
  setInterval(() => { refreshConvs().catch(() => {}); }, 60000);
}

function paintMe() {
  const name = $('#my-name');
  if (name) name.textContent = S.me.displayName;
  const handle = $('#my-handle');
  if (handle) handle.textContent = S.me.email || '';
  const av = $('#my-avatar');
  if (av) {
    av.textContent = initials(S.me.displayName);
    if (S.me.avatarColor) av.style.background = S.me.avatarColor;
  }
}
function showAnnouncement(text) {
  const box = $('#app-notice');
  const body = (text || '').trim();
  if (!body) { box.hidden = true; box.textContent = ''; return; }
  box.textContent = body;
  box.hidden = false;
}

function setTitle() {
  const n = S.convs.reduce((sum, c) => sum + (c.unread || 0), 0);
  S.unreadTotal = n;
  document.title = (n ? `(${n}) ` : '') + 'DARK';
}

$('#btn-back').addEventListener('click', () => {
  if (window.innerWidth > 820) return;
  $('#app').classList.add('show-list');
  renderConvList();
});

$('#btn-logout').addEventListener('click', async () => {
  try { await api('/api/logout', { method: 'POST' }); } catch { /* offline is fine */ }
  localStorage.removeItem(TOKEN_KEY);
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
  es.onopen = () => { catchUp(); };
}

/** Anything missed while the event stream was down is fetched here. */
async function catchUp() {
  try {
    await refreshConvs();
    if (S.active) {
      const { messages } = await api('/api/messages?convId=' + encodeURIComponent(S.active.id));
      for (const m of messages) {
        if (!S.rendered.has(m.id)) await receiveMessage(m, { silent: true });
      }
      scrollToBottom();
    }
    await flushOutbox();
  } catch { /* offline: the next open will try again */ }
}

async function onEvent(data) {
  if (data.type === 'message') {
    const msg = data.message;
    const isActive = !!(S.active && msg.convId === S.active.id);
    // Always decrypt, even in the background: group sender keys and session
    // handshakes arrive as normal messages and must be processed either way.
    const payload = await receiveMessage(msg, { render: isActive, silent: !isActive });
    if (!isActive) {
      await refreshConvs();
      if (payload && payload.t === 'text' && msg.senderId !== S.me.id) notifyIncoming(msg, payload);
    }
    return;
  }
  if (data.type === 'conversation') {
    if (data.removed && S.active && S.active.id === data.convId) {
      S.active = null;
      $('#chat-inner').hidden = true;
      $('#empty-state').hidden = false;
      $('#messages').innerHTML = '';
      S.rendered.clear();
      toast('اتشلت من المجموعة');
    }
    await refreshConvs();
    return;
  }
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
  if (data.type === 'delete') {
    // Recalled by the sender: the ciphertext is gone server-side, so this is
    // the only copy of the plaintext that can still be around. Drop it.
    S.payloads.delete(data.messageId);
    idbDel('msgs', data.messageId).catch(() => {});
    const node = document.querySelector(`[data-msg="${data.messageId}"]`);
    if (node) {
      paintDeleted(node, node.classList.contains('mine'));
      node.querySelectorAll('.reactions').forEach((n) => { n.hidden = true; n.innerHTML = ''; });
    }
    S.lastByConv.delete(data.convId);
    refreshConvs().catch(() => {});
    return;
  }
  if (data.type === 'delete-for-me') {
    const node = document.querySelector(`[data-msg="${data.messageId}"]`);
    if (node) node.remove();
    S.payloads.delete(data.messageId);
    idbDel('msgs', data.messageId).catch(() => {});
    return;
  }
  if (data.type === 'clear') {
    if (S.active && S.active.id === data.convId) {
      $('#messages').innerHTML = '';
      S.rendered.clear();
      S.payloads.clear();
      S.lastByConv.delete(data.convId);
      S.lastDay = null;
      S.activeDayConv = data.convId;
    }
    refreshConvs().catch(() => {});
    return;
  }
  if (data.type === 'status') { await refreshStatuses(); return; }
  if (data.type === 'status-view') { await refreshStatuses(); return; }
  if (data.type === 'conv-state') {
    const conv = S.convs.find((c) => c.id === data.convId);
    if (conv) Object.assign(conv, data.state);
    if (S.active && S.active.id === data.convId) { Object.assign(S.active, data.state); applyWallpaper(S.active); }
    renderConvList();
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

/* ================= التبويبات ================= */

function showView(view) {
  const chats = view !== 'contacts';
  $('#view-chats').hidden = !chats;
  $('#view-contacts').hidden = chats;
  document.querySelectorAll('.main-tab').forEach((t) => t.classList.toggle('active', t.dataset.view === (chats ? 'chats' : 'contacts')));
  document.querySelectorAll('.nav-item').forEach((t) => t.classList.toggle('active', t.dataset.view === (chats ? 'chats' : 'contacts')));
}

document.querySelectorAll('.main-tab').forEach((tab) => {
  tab.addEventListener('click', () => showView(tab.dataset.view));
});

document.querySelectorAll('.nav-item').forEach((item) => {
  item.addEventListener('click', () => {
    if (item.dataset.view === 'profile') { openProfile(); return; }
    $('#app').classList.add('show-list');
    showView(item.dataset.view);
  });
});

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
  setTitle();
  const q = S.filter.trim().toLowerCase();
  if (!S.convs.length) { emptyRow('مفيش محادثات لسه. افتح «جهات الاتصال» وابدأ مع حد.', list); return; }
  const matched = q ? S.convs.filter((c) => convTitle(c).toLowerCase().includes(q)) : S.convs;
  const archived = matched.filter((c) => c.archived);
  const shown = matched.filter((c) => !c.archived);
  if (!matched.length) { emptyRow('مفيش محادثة بالاسم ده.', list); return; }
  if (archived.length) {
    const row = el('div', 'conv archived-row');
    const av = el('div', 'avatar');
    av.innerHTML = ICON('archive');
    const body = el('div', 'conv-body');
    const top = el('div', 'conv-top');
    top.append(el('strong', null, 'المؤرشفة'));
    top.append(el('span', 'conv-time', String(archived.length)));
    body.append(top);
    body.append(el('div', 'conv-bottom', S.archivedOpen ? 'اضغط للإخفاء' : 'اضغط للعرض'));
    row.append(av, body);
    row.addEventListener('click', () => { S.archivedOpen = !S.archivedOpen; renderConvList(); });
    list.append(row);
    if (S.archivedOpen) for (const conv of archived) list.append(convRow(conv));
  }
  for (const conv of shown) list.append(convRow(conv));
}

function convRow(conv) {
  const peer = conv.type === 'direct' ? conv.members.find((m) => m.id !== S.me.id) : null;
  const node = el('div', 'conv' + (S.active && S.active.id === conv.id ? ' active' : ''));
  const av = el('div', 'avatar' + (peer && peer.online ? ' online' : ''));
  if (conv.type === 'group') av.innerHTML = ICON('users');
  else av.textContent = initials(convTitle(conv));
  if (peer && peer.avatarColor) av.style.background = peer.avatarColor;
  const body = el('div', 'conv-body');
  const top = el('div', 'conv-top');
  const nameRow = el('strong');
  if (conv.pinned) nameRow.innerHTML = ICON('pin', 'ico sm') + ' ';
  nameRow.append(document.createTextNode(convTitle(conv)));
  top.append(nameRow);
  const timeRow = el('span', 'conv-time');
  if (conv.mutedUntil && (conv.mutedUntil < 0 || conv.mutedUntil > Date.now())) timeRow.innerHTML = ICON('bell-off', 'ico sm') + ' ';
  timeRow.append(document.createTextNode(conv.lastMessageAt ? fmtListTime(conv.lastMessageAt) : ''));
  top.append(timeRow);
  body.append(top);
  const bottom = el('div', 'conv-bottom');
  const preview = el('div', 'conv-preview');
  const last = S.lastByConv.get(conv.id);
  if (last) {
    const label = last.t === 'voice' ? '🎤 رسالة صوتية'
      : last.t === 'file' ? '📎 ' + (last.name || 'ملف')
      : String(last.text || '').replace(/\s+/g, ' ');
    preview.append(document.createTextNode((last.forwarded ? '↪ ' : '') + label.slice(0, 60)));
  } else if (conv.lastMessage && conv.lastMessage.deleted) {
    preview.append(document.createTextNode('تم حذف هذه الرسالة'));
  } else if (conv.lastMessage && conv.lastMessage.kind === 'file') {
    preview.append(document.createTextNode('📎 ملف'));
  } else if (conv.type === 'group') {
    preview.append(document.createTextNode(`${conv.members.length} أعضاء`));
  } else {
    preview.append(document.createTextNode(peer && peer.online ? 'متصل الآن' : 'رسائل مشفّرة'));
  }
  bottom.append(preview);
  if (conv.unread) bottom.append(el('span', 'badge', String(conv.unread)));
  body.append(bottom);
  node.append(av, body);
  node.addEventListener('click', () => openConv(conv.id));
  let pressTimer = null;
  const startPress = () => { pressTimer = setTimeout(() => { pressTimer = null; openConvMenu(conv); }, 520); };
  const cancelPress = () => { if (pressTimer) { clearTimeout(pressTimer); pressTimer = null; } };
  node.addEventListener('pointerdown', startPress);
  node.addEventListener('pointerup', cancelPress);
  node.addEventListener('pointercancel', cancelPress);
  node.addEventListener('pointerleave', cancelPress);
  node.addEventListener('contextmenu', (e) => { e.preventDefault(); openConvMenu(conv); });
  return node;
}
async function refreshUsers() {
  const { users } = await api('/api/users');
  S.users = users;
  renderPeople();
}

async function openPerson(u) {
  try {
    const { conversation } = await api('/api/conversations/direct', { method: 'POST', body: { peerId: u.id } });
    await refreshConvs();
    await openConv(conversation.id);
  } catch (e) {
    toast(e.message, true);
  }
}

function renderPeople() {
  const list = $('#people-list');
  if (!list) return;
  list.innerHTML = '';
  const q = S.filter.trim().toLowerCase();
  const people = q ? S.users.filter((u) => u.displayName.toLowerCase().includes(q)) : S.users;
  if (!S.users.length) { emptyRow('لسه محدش تاني سجّل. ابعت اللينك لأصحابك.', list); return; }
  if (!people.length) { emptyRow('مفيش حد بالاسم ده.', list); return; }
  for (const u of people) {
    const row = el('div', 'conv');
    const av = el('div', 'avatar' + (u.online ? ' online' : ''));
    av.textContent = initials(u.displayName);
    if (u.avatarColor) av.style.background = u.avatarColor;
    const body = el('div', 'conv-body');
    const top = el('div', 'conv-top');
    top.append(el('strong', null, u.displayName));
    body.append(top);
    const bottom = el('div', 'conv-bottom');
    bottom.append(el('div', 'conv-preview', u.online ? 'متصل الآن' : 'اضغط تبدأ محادثة'));
    body.append(bottom);
    row.append(av, body);
    row.addEventListener('click', () => openPerson(u));
    list.append(row);
  }
}
async function openConv(convId) {
  const conv = S.convs.find((c) => c.id === convId) || (await api('/api/conversations')).conversations.find((c) => c.id === convId);
  if (!conv) return;
  S.active = conv;
  $('#app').classList.remove('show-list');
  $('#empty-state').hidden = true;
  $('#chat-inner').hidden = false;
  $('#messages').innerHTML = '';
  S.rendered.clear();
  $('#typing').hidden = true;
  S.lastDay = null;
  S.activeDayConv = convId;
  applyWallpaper(conv);
  $('#emoji-panel').hidden = true;
  clearReply();
  syncComposerButtons();
  renderChatHeader();
  renderConvList();

  const { messages, receipts } = await api('/api/messages?convId=' + encodeURIComponent(convId));
  S.receipts.clear();
  for (const r of receipts) {
    if (!S.receipts.has(r.message_id)) S.receipts.set(r.message_id, new Set());
    S.receipts.get(r.message_id).add(r.user_id);
  }
  S.starred.clear();
  for (const m of messages) if (m.starred) S.starred.add(m.id);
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
    const parts = [];
    if (peer && peer.online) parts.push('متصل الآن');
    else if (peer && peer.lastSeenAt) parts.push('آخر ظهور ' + fmtWhen(peer.lastSeenAt));
    parts.push('🔒 E2EE');
    $('#peer-status').textContent = parts.join(' · ');
    $('#btn-add-member').hidden = true;
  }
}

function fmtWhen(ts) {
  const diff = Date.now() - Number(ts || 0);
  if (!ts) return '—';
  if (diff < 60000) return 'دلوقتي';
  if (diff < 3600000) return `من ${Math.round(diff / 60000)} دقيقة`;
  if (diff < 86400000) return `من ${Math.round(diff / 3600000)} ساعة`;
  return new Date(Number(ts)).toLocaleDateString('ar-EG', { day: 'numeric', month: 'short' });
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

/** Start the key handshake in the background; delivery never waits for it. */
async function startHandshake(peer) {
  const existing = await getSession(peer.id);
  if (existing) return;
  const convId = directConvId(S.me.id, peer.id);
  if (S.me.id < peer.id) {
    const st = await C.initiatorSession({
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
    return;
  }
  await api('/api/conversations/direct', { method: 'POST', body: { peerId: peer.id } });
  await sendControl(convId, 'session-request', {});
}

/** Post a message with a couple of quick retries before giving up. */
async function postMessage(body, attempts = 3) {
  let last;
  for (let i = 0; i < attempts; i++) {
    try {
      return await api('/api/messages', { method: 'POST', body });
    } catch (e) {
      last = e;
      if (i < attempts - 1) await new Promise((r) => setTimeout(r, 500 * (i + 1)));
    }
  }
  throw last;
}

/** Encrypt to the peer's published identity key: no session, no wait. */
async function sendSealed(conv, peer, payload) {
  if (!peer || !peer.identityPub) {
    throw new Error('الطرف ده لسه مفيهوش مفتاح تشفير');
  }
  const sealed = await C.sealMessage({
    identityPrivKey: S.identity.dhPrivateKey,
    peerIdentityPub: peer.identityPub,
    convId: conv.id,
    payload,
  });
  const sig = await C.signMessage(S.identity.signPrivateKey, C.sealAad(conv.id, sealed.header.epk));
  const res = await postMessage({
    convId: conv.id,
    kind: 'sealed',
    header: sealed.header,
    iv: sealed.iv,
    ct: sealed.ct,
    sig,
    ttlMs: payload.ttl || 0,
  });
  await cachePayload(res.message.id, payload);
  if (payload.t === 'reaction' || payload.t === 'vote') { S.rendered.add(res.message.id); return res.message; }
  S.lastByConv.set(conv.id, payload);
  if (S.active && S.active.id === conv.id) {
    renderMessage(res.message, payload);
    scrollToBottom();
  }
  return res.message;
}

const ttlMs = () => Number($('#ttl').value) || 0;

async function currentPeer(conv) {
  const peer = conv.members.find((m) => m.id !== S.me.id);
  if (!peer) throw new Error('محادثة غير صالحة');
  return peer;
}

async function sendEncrypted(conv, payload) {
  if (conv.type === 'group') return sendGroup(conv, payload);
  const peer = await currentPeer(conv);
  const st = await getSession(peer.id);
  if (!st) {
    // No ratchet yet: seal the message to the peer's published key so it is
    // delivered now. The handshake runs in the background for what follows.
    const sent = await sendSealed(conv, peer, payload);
    startHandshake(peer).catch(() => {});
    return sent;
  }
  const enc = await C.encryptMessage(st, conv.id, payload);
  await saveSession(peer.id, enc.state);
  const sig = await C.signMessage(S.identity.signPrivateKey, C.enc(aadString(conv.id, enc.header, enc.iv, enc.ct)));
  const res = await postMessage({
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
  if (payload.t === 'reaction' || payload.t === 'vote') { S.rendered.add(res.message.id); return res.message; }
  S.lastByConv.set(conv.id, payload);
  if (S.active && S.active.id === conv.id) {
    renderMessage(res.message, payload);
    scrollToBottom();
  }
  return res.message;
}

async function sendTextMessage() {
  const input = $('#message-input');
  const text = input.value.trim();
  if (!text || !S.active) return;
  input.value = '';
  input.style.height = 'auto';
  syncComposerButtons();
  const payload = { t: 'text', text, at: Date.now(), burn: $('#burn').checked, ttl: ttlMs() };
  if (S.replyTo) payload.replyTo = S.replyTo;
  clearReply();

  // Show it before the network answers, the way a chat is expected to behave.
  const tempId = 'tmp_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
  const optimistic = {
    id: tempId,
    convId: S.active.id,
    senderId: S.me.id,
    kind: 'text',
    createdAt: Date.now(),
    header: {},
    iv: null,
    ct: null,
    sig: null,
    expiresAt: payload.ttl ? Date.now() + payload.ttl : null,
  };
  renderMessage(optimistic, payload);
  scrollToBottom();

  try {
    await sendEncrypted(S.active, payload);
    const node = document.querySelector(`[data-msg="${tempId}"]`);
    if (node) node.remove();
    S.rendered.delete(tempId);
    await markRead();
  } catch (e) {
    const node = document.querySelector(`[data-msg="${tempId}"]`);
    if (node) {
      node.classList.add('failed');
      node.title = e.message;
      const meta = node.querySelector('.msg-meta');
      if (meta) meta.insertBefore(el('span', 'tick', '⚠'), meta.firstChild);
    }
    queueOutbox(S.active.id, payload);
    toast('الرسالة محفوظة وهتتبعت لما النت يرجع', true);
  }
}

/* ---------- صندوق الصادر: مفيش رسالة بتضيع ---------- */

const OUTBOX_KEY = 'dark.outbox';

function readOutbox() {
  try { return JSON.parse(localStorage.getItem(OUTBOX_KEY) || '[]'); } catch { return []; }
}

function writeOutbox(list) {
  try { localStorage.setItem(OUTBOX_KEY, JSON.stringify(list.slice(-40))); } catch { /* full */ }
}

function queueOutbox(convId, payload) {
  const list = readOutbox();
  list.push({ convId, payload, at: Date.now() });
  writeOutbox(list);
}

let flushing = false;
async function flushOutbox() {
  if (flushing || !navigator.onLine) return;
  const list = readOutbox();
  if (!list.length) return;
  flushing = true;
  const keep = [];
  for (const item of list) {
    try {
      let conv = S.convs.find((c) => c.id === item.convId);
      if (!conv) {
        const { conversations } = await api('/api/conversations');
        conv = conversations.find((c) => c.id === item.convId);
      }
      if (!conv) continue;
      await sendEncrypted(conv, item.payload);
    } catch {
      keep.push(item);
    }
  }
  writeOutbox(keep);
  flushing = false;
}

window.addEventListener('online', () => { flushOutbox(); });

/* ---------- تسجيل رسالة صوتية ---------- */

let rec = { active: false, media: null, chunks: [], startedAt: 0, timer: null, cancelled: false, mime: '', stream: null };

function micSupported() {
  return !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia && window.MediaRecorder);
}

function syncComposerButtons() {
  const has = $('#message-input').value.trim().length > 0;
  $('#btn-send').hidden = !has;
  $('#btn-mic').hidden = has;
}

async function startRecording() {
  if (rec.active) return;
  if (!S.active) { toast('افتح محادثة الأول', true); return; }
  if (!micSupported()) { toast('المتصفح ده مش بيدعم تسجيل الصوت', true); return; }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const mime = ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4']
      .find((m) => window.MediaRecorder.isTypeSupported && MediaRecorder.isTypeSupported(m)) || '';
    const media = new MediaRecorder(stream, mime ? { mimeType: mime } : undefined);
    rec = { active: true, media, chunks: [], startedAt: Date.now(), timer: null, cancelled: false, mime: mime || 'audio/webm', stream };
    media.ondataavailable = (e) => { if (e.data && e.data.size) rec.chunks.push(e.data); };
    media.onstop = () => { finishRecording().catch((e) => toast(e.message, true)); };
    media.start();
    $('#rec-bar').hidden = false;
    $('#emoji-panel').hidden = true;
    rec.timer = setInterval(() => {
      const secs = Math.floor((Date.now() - rec.startedAt) / 1000);
      $('#rec-time').textContent = fmtDur(secs);
      if (secs >= 120) stopRecording(true);
    }, 250);
  } catch (e) {
    toast(e && e.name === 'NotAllowedError' ? 'المتصفح رفض إذن الميكروفون' : 'تعذر تشغيل الميكروفون', true);
  }
}

function stopRecording(send) {
  if (!rec.active) return;
  rec.cancelled = !send;
  clearInterval(rec.timer);
  try { rec.media.stop(); } catch { /* already stopped */ }
  if (rec.stream) rec.stream.getTracks().forEach((t) => t.stop());
  $('#rec-bar').hidden = true;
}

async function finishRecording() {
  const chunks = rec.chunks || [];
  const mime = rec.mime || 'audio/webm';
  const elapsed = Date.now() - rec.startedAt;
  const cancelled = rec.cancelled;
  rec.active = false;
  if (cancelled) return;
  if (!chunks.length) { toast('التسجيل كان قصير جدًا', true); return; }
  if (elapsed < 700) { toast('اضغط المايك وسجّل شوية أطول', true); return; }
  const dur = Math.max(1, Math.round(elapsed / 1000));
  const blob = new Blob(chunks, { type: mime });
  const bytes = new Uint8Array(await blob.arrayBuffer());
  const enc = await C.encryptFile(bytes);
  const ttl = ttlMs();
  const { id } = await api(`/api/files?convId=${encodeURIComponent(S.active.id)}&ttlMs=${ttl}`, {
    method: 'POST', raw: C.ub64(enc.ctB64), body: C.ub64(enc.ctB64),
  });
  await sendEncrypted(S.active, {
    t: 'voice', fileId: id, key: enc.keyB64, iv: enc.iv, mime,
    size: bytes.length, dur, at: Date.now(), burn: $('#burn').checked, ttl,
  });
}

$('#btn-mic').addEventListener('click', () => {
  if (rec.active) stopRecording(true);
  else startRecording();
});
$('#btn-rec-cancel').addEventListener('click', () => stopRecording(false));

/* ---------- لوحة الإيموجي ---------- */

const EMOJI_SET = ['😀','😁','😂','🤣','😊','😍','😘','😎','🤔','😅','😢','😭','😡','🥰','😴','👍','👎','🙏','👏','💪','🔥','❤️','💔','✨','🎉','🌙','☀️','⭐','✅','❌','📌','🎤','📎','💬','🤲','🕌','📖','🌹','🍵','🎁'];
let emojiBuilt = false;

$('#btn-emoji').addEventListener('click', () => {
  const panel = $('#emoji-panel');
  if (!panel.hidden) { panel.hidden = true; return; }
  if (!emojiBuilt) {
    for (const emoji of EMOJI_SET) {
      const b = el('button', null, emoji);
      b.type = 'button';
      b.addEventListener('click', () => insertAtCursor(emoji));
      panel.append(b);
    }
    emojiBuilt = true;
  }
  panel.hidden = false;
  $('#message-input').focus();
});

function insertAtCursor(text) {
  const input = $('#message-input');
  const start = input.selectionStart === null ? input.value.length : input.selectionStart;
  const end = input.selectionEnd === null ? input.value.length : input.selectionEnd;
  input.value = input.value.slice(0, start) + text + input.value.slice(end);
  input.selectionStart = input.selectionEnd = start + text.length;
  input.focus();
  syncComposerButtons();
}

$('#btn-send').addEventListener('click', sendTextMessage);
$('#message-input').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendTextMessage(); }
});
$('#message-input').addEventListener('input', () => {
  const t = $('#message-input');
  syncComposerButtons();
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
    const convId = directConvId(S.me.id, member.id);
    try {
      const st = await ensureSession(member);
      if (!st) {
        // No ratchet yet: seal this member's copy of the key to their identity
        // key, so group messages work before any direct chat exists.
        await sendSealed({ id: convId }, member, payloadBase);
        continue;
      }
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
  if (payload.t === 'reaction' || payload.t === 'vote') { S.rendered.add(res.message.id); return res.message; }
  renderMessage(res.message, payload);
  scrollToBottom();
  return res.message;
}

/* ================= receiving ================= */

async function receiveMessage(msg, opts = {}) {
  if (msg.kind === 'session-init') return onSessionInit(msg);
  // eslint-disable-next-line no-unused-vars
  if (msg.kind === 'session-request') return onSessionRequest(msg);
  if (S.rendered.has(msg.id)) return null;

  if (msg.deleted) {
    S.payloads.delete(msg.id);
    idbDel('msgs', msg.id).catch(() => {});
    if (opts.render !== false) renderMessage(msg, null);
    return null;
  }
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
    return null;
  }
  if (payload && payload.t === 'reaction') {
    S.rendered.add(msg.id);
    applyReaction(msg, payload);
    return null;
  }
  if (payload && payload.t === 'vote') {
    S.rendered.add(msg.id);
    applyVote(msg, payload);
    return null;
  }
  if (msg.kind === 'sealed') {
    // The ratchet can start now that both sides exist; delivery already happened.
    findUser(msg.senderId).then((peer) => { if (peer) startHandshake(peer).catch(() => {}); }).catch(() => {});
  }
  await cachePayload(msg.id, payload);
  if (payload && payload.t !== 'reaction') S.lastByConv.set(msg.convId, payload);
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
  return payload;
}

async function decryptIncoming(msg) {
  if (msg.kind === 'sealed') return decryptSealed(msg);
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

async function decryptSealed(msg) {
  const peer = await findUser(msg.senderId);
  if (msg.sig && peer) {
    const ok = await C.verifyMessage(peer.signPub, msg.sig, C.sealAad(msg.convId, msg.header.epk));
    if (!ok) throw new Error('التوقيع مش صحيح');
  }
  return C.openSealed({
    identityPrivKey: S.identity.dhPrivateKey,
    convId: msg.convId,
    header: msg.header,
    iv: msg.iv,
    ct: msg.ct,
  });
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
  const showing = !!(S.active && S.active.id === convId);
  for (const m of messages) {
    if (m.id === msg.id) continue;
    if (m.kind !== 'text' && m.kind !== 'file' && m.kind !== 'group') continue;
    if (S.rendered.has(m.id)) continue;
    // Only paint into the open conversation; anything else stays decrypted in
    // the cache until its conversation is opened.
    await receiveMessage(m, { render: showing, silent: !showing });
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

function maybeDaySeparator(convId, ts) {
  if (S.activeDayConv !== convId) { S.activeDayConv = convId; S.lastDay = null; }
  const key = new Date(Number(ts)).toDateString();
  if (S.lastDay === key) return;
  S.lastDay = key;
  const sep = el('div', 'day-sep');
  sep.append(el('span', null, fmtDay(ts)));
  $('#messages').append(sep);
}

function renderMessage(msg, payload) {
  if (S.rendered.has(msg.id)) return;
  if (payload && payload.t === 'vote') {
    // A vote is not a bubble: it only updates the poll it belongs to.
    S.rendered.add(msg.id);
    applyVote(msg, payload);
    return;
  }
  const mine = msg.senderId === S.me.id;
  maybeDaySeparator(msg.convId, msg.createdAt);
  const node = el('div', 'msg ' + (mine ? 'mine' : 'theirs'));
  node.dataset.msg = msg.id;

  const isGroup = S.active && S.active.type === 'group' && msg.convId === S.active.id;
  if (isGroup && !mine) {
    const author = S.active.members.find((m) => m.id === msg.senderId);
    node.append(el('div', 'who', author ? author.displayName : 'عضو'));
  }

  const bubble = el('div', 'bubble');
  if (msg.deleted) {
    bubble.classList.add('deleted');
    const delBody = el('div', 'del-body');
    delBody.innerHTML = ICON('ban', 'ico sm');
    delBody.append(el('span', 'text', mine ? 'أنت حذفت هذه الرسالة' : 'تم حذف هذه الرسالة'));
    bubble.append(delBody);
    node.dataset.deleted = '1';
  } else if (!payload || payload.t === 'error') {
    bubble.classList.add('cipher-note');
    bubble.textContent = 'رسالة مشفّرة — ' + (payload ? payload.text : 'مستنية المفتاح');
  } else if (payload.t === 'text') {
    if (payload.replyTo) bubble.append(quoteNode(payload.replyTo));
    if (payload.forwarded) bubble.append(el('div', 'fwd-label', '↪ محوّلة'));
    if (payload.broadcast) bubble.append(el('div', 'fwd-label', '📢 بث: ' + payload.broadcast));
    bubble.append(el('span', 'text', payload.text));
  } else if (payload.t === 'voice') {
    if (payload.replyTo) bubble.append(quoteNode(payload.replyTo));
    if (payload.forwarded) bubble.append(el('div', 'fwd-label', '↪ محوّلة'));
    bubble.append(renderVoice(payload));
  } else if (payload.t === 'file') {
    if (payload.replyTo) bubble.append(quoteNode(payload.replyTo));
    if (payload.forwarded) bubble.append(el('div', 'fwd-label', '↪ محوّلة'));
    bubble.append(renderFile(payload));
  } else if (payload.t === 'poll') {
    bubble.append(renderPoll(payload));
  } else if (payload.t === 'contact') {
    bubble.append(renderContact(payload));
  } else if (payload.t === 'location') {
    bubble.append(renderLocation(payload));
  } else {
    bubble.textContent = '—';
  }

  const meta = el('span', 'msg-meta');
  if (S.starred.has(msg.id)) {
    const s = el('span', 'tick star');
    s.innerHTML = ICON('star', 'ico sm');
    meta.append(s);
  }
  meta.append(el('span', null, fmtTime(msg.createdAt)));
  if (mine && !msg.deleted) {
    const tick = el('span', 'tick', '✓');
    if (S.receipts.get(msg.id) && S.receipts.get(msg.id).size) { tick.textContent = '✓✓'; tick.classList.add('read'); }
    meta.append(tick);
  }
  if (msg.expiresAt) {
    const timer = el('span', 'tick');
    timer.innerHTML = ICON('clock', 'ico sm');
    meta.append(timer);
    const tickDown = () => {
      const left = msg.expiresAt - Date.now();
      if (left <= 0) { node.remove(); clearInterval(iv); return; }
      timer.innerHTML = ICON('clock', 'ico sm') + ' ' + Math.ceil(left / 1000);
    };
    const iv = setInterval(tickDown, 1000);
    tickDown();
  }
  if (payload && payload.burn) {
    const burnIcon = el('span', 'tick');
    burnIcon.innerHTML = ICON('flame', 'ico sm');
    meta.append(burnIcon);
  }
  meta.append(actionBar(msg, payload));
  bubble.append(meta);
  node.append(bubble);

  const reactBox = el('div', 'reactions');
  reactBox.dataset.reactions = msg.id;
  reactBox.hidden = true;
  node.append(reactBox);

  $('#messages').append(node);
  S.rendered.add(msg.id);
  if (payload && payload.t !== 'reaction') S.lastByConv.set(msg.convId, payload);
  paintReactions(msg.id);
  attachMsgGestures(node, msg, payload);
}
function renderVoice(payload) {
  const wrap = el('div', 'voice');
  const btn = el('button', 'voice-play');
  btn.innerHTML = ICON('play', 'ico sm');
  btn.title = 'تشغيل الرسالة الصوتية';
  const body = el('div', 'voice-body');
  const wave = el('div', 'wave');
  for (let i = 0; i < 26; i++) {
    const bar = document.createElement('i');
    bar.style.height = (4 + Math.round(12 * Math.abs(Math.sin((i + 1) * 1.7)))) + 'px';
    wave.append(bar);
  }
  body.append(wave, el('div', 'voice-dur', fmtDur(payload.dur || 0)));
  const audio = el('audio');
  audio.preload = 'none';
  let url = null;
  let loading = false;
  btn.addEventListener('click', async () => {
    if (loading) return;
    if (!url) {
      loading = true;
      btn.innerHTML = ICON('clock', 'ico sm');
      try {
        const res = await fetch('/api/files/' + payload.fileId, { headers: { authorization: 'Bearer ' + S.token } });
        if (!res.ok) throw new Error('تعذر تحميل الرسالة الصوتية');
        const bytes = new Uint8Array(await res.arrayBuffer());
        const plain = await C.decryptFile(payload.key, payload.iv, C.b64(bytes));
        url = URL.createObjectURL(new Blob([plain], { type: payload.mime || 'audio/webm' }));
        audio.src = url;
      } catch (e) {
        toast(e.message, true);
        btn.innerHTML = ICON('play', 'ico sm');
        loading = false;
        return;
      }
      loading = false;
    }
    if (audio.paused) {
      audio.play().catch(() => toast('المتصفح منع التشغيل، جرب تاني', true));
      btn.innerHTML = ICON('pause', 'ico sm');
      wave.classList.add('playing');
    } else {
      audio.pause();
      btn.innerHTML = ICON('play', 'ico sm');
      wave.classList.remove('playing');
    }
  });
  audio.addEventListener('ended', () => {
    btn.innerHTML = ICON('play', 'ico sm');
    wave.classList.remove('playing');
  });
  wrap.append(btn, body, audio);
  return wrap;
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
    img.title = 'اضغط للعرض والتكبير';
    img.addEventListener('click', async () => {
      try {
        const plain = await load();
        openViewer(URL.createObjectURL(new Blob([plain], { type: payload.mime })), payload.name || '');
      } catch (e) { toast(e.message, true); }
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

/* ================= ردود، تفاعلات، إشعارات، بحث ================= */

function quoteNode(r) {
  const q = el('div', 'quote');
  q.append(el('strong', null, r.name || 'رسالة'));
  q.append(el('span', null, String(r.text || '').slice(0, 90)));
  return q;
}

function memberName(uid) {
  if (uid === S.me.id) return S.me.displayName;
  const m = S.active && S.active.members.find((x) => x.id === uid);
  return m ? m.displayName : 'عضو';
}

function actionBar(msg, payload) {
  const bar = el('div', 'msg-actions');
  const replyBtn = el('button');
  replyBtn.innerHTML = ICON('reply');
  replyBtn.title = 'رد';
  replyBtn.addEventListener('click', (e) => { e.stopPropagation(); startReply(msg, payload); });
  const reactBtn = el('button');
  reactBtn.innerHTML = ICON('smile');
  reactBtn.title = 'تفاعل';
  reactBtn.addEventListener('click', (e) => { e.stopPropagation(); openEmojiPop(msg.id, reactBtn); });
  bar.append(replyBtn, reactBtn);
  return bar;
}

function startReply(msg, payload) {
  const text = payload && payload.t === 'text'
    ? payload.text
    : payload && payload.t === 'file' ? 'ملف: ' + (payload.name || '') : 'رسالة';
  S.replyTo = { id: msg.id, name: memberName(msg.senderId), text };
  $('#reply-name').textContent = S.replyTo.name;
  $('#reply-snippet').textContent = String(text).slice(0, 80);
  $('#reply-bar').hidden = false;
  $('#message-input').focus();
}

function clearReply() {
  S.replyTo = null;
  $('#reply-bar').hidden = true;
}

$('#btn-reply-cancel').addEventListener('click', clearReply);

const chatMenuBtn = $('#btn-chat-menu');
if (chatMenuBtn) chatMenuBtn.addEventListener('click', openChatMenu);

const broadcastsBtn = $('#btn-broadcasts');
if (broadcastsBtn) broadcastsBtn.addEventListener('click', async () => { await refreshUsers(); await refreshBroadcasts(); openBroadcasts(); });

const EMOJIS = ['👍', '❤️', '😂', '😮', '😢', '🙏'];

function reactionsFor(msgId) {
  if (!S.reactions.has(msgId)) S.reactions.set(msgId, new Map());
  return S.reactions.get(msgId);
}

function applyReaction(msg, payload) {
  const map = reactionsFor(payload.target);
  const set = new Set(map.get(payload.emoji) || []);
  if (payload.op === 'remove') set.delete(msg.senderId); else set.add(msg.senderId);
  if (set.size) map.set(payload.emoji, set); else map.delete(payload.emoji);
  paintReactions(payload.target);
}

function paintReactions(msgId) {
  const box = document.querySelector(`[data-reactions="${msgId}"]`);
  if (!box) return;
  const map = S.reactions.get(msgId);
  box.innerHTML = '';
  if (!map || !map.size) { box.hidden = true; return; }
  box.hidden = false;
  for (const [emoji, users] of map) {
    const chip = el('button', 'reaction' + (users.has(S.me.id) ? ' mine' : ''));
    chip.textContent = `${emoji} ${users.size}`;
    chip.title = [...users].map(memberName).join('، ');
    chip.addEventListener('click', (e) => {
      e.stopPropagation();
      toggleReaction(msgId, emoji, users.has(S.me.id));
    });
    box.append(chip);
  }
}

async function toggleReaction(msgId, emoji, mine) {
  const map = reactionsFor(msgId);
  const set = new Set(map.get(emoji) || []);
  if (mine) set.delete(S.me.id); else set.add(S.me.id);
  if (set.size) map.set(emoji, set); else map.delete(emoji);
  paintReactions(msgId);
  try {
    await sendEncrypted(S.active, { t: 'reaction', target: msgId, emoji, op: mine ? 'remove' : 'add', at: Date.now() });
  } catch (e) {
    toast(e.message, true);
  }
}

function openEmojiPop(msgId, anchor) {
  document.querySelectorAll('.emoji-pop').forEach((n) => n.remove());
  const pop = el('div', 'emoji-pop');
  for (const emoji of EMOJIS) {
    const b = el('button', null, emoji);
    b.addEventListener('click', (ev) => {
      ev.stopPropagation();
      const map = reactionsFor(msgId);
      const mine = !!(map.get(emoji) && map.get(emoji).has(S.me.id));
      toggleReaction(msgId, emoji, mine);
      pop.remove();
    });
    pop.append(b);
  }
  anchor.parentElement.append(pop);
  setTimeout(() => document.addEventListener('click', () => pop.remove(), { once: true }), 0);
}

function notifyIncoming(msg, payload) {
  if (!('Notification' in window) || Notification.permission !== 'granted' || !document.hidden) return;
  const conv = S.convs.find((c) => c.id === msg.convId);
  if (conv && conv.mutedUntil && (conv.mutedUntil < 0 || conv.mutedUntil > Date.now())) return;
  const title = conv ? convTitle(conv) : 'DARK';
  try {
    new Notification(title, { body: String(payload.text || '').slice(0, 120), tag: msg.convId });
  } catch { /* some browsers refuse without a service worker */ }
}

/* ================= قائمة الرسالة (ضغط مطوّل) ================= */

function paintDeleted(node, mine) {
  if (!node) return;
  const bubble = node.querySelector('.bubble');
  if (!bubble) return;
  const meta = bubble.querySelector('.msg-meta');
  if (meta) meta.querySelectorAll('.tick').forEach((t) => t.remove());
  bubble.innerHTML = '';
  bubble.classList.remove('cipher-note');
  bubble.classList.add('deleted');
  const delBody = el('div', 'del-body');
  delBody.innerHTML = ICON('ban', 'ico sm');
  delBody.append(el('span', 'text', mine ? 'أنت حذفت هذه الرسالة' : 'تم حذف هذه الرسالة'));
  bubble.append(delBody);
  if (meta) bubble.append(meta);
  node.dataset.deleted = '1';
}

/** ورقة سفلية عامة: أزرار بأيقونات، أو صف إيموجي للتفاعل. */
function openSheet(items) {
  document.querySelectorAll('.msg-menu').forEach((n) => n.remove());
  const sheet = el('div', 'msg-menu');
  for (const it of items) {
    if (it.reacts) {
      const row = el('div', 'mm-reacts');
      for (const emo of EMOJIS) {
        const b = el('button', 'mm-emo', emo);
        b.addEventListener('click', (ev) => { ev.stopPropagation(); sheet.remove(); it.reacts(emo); });
        row.append(b);
      }
      sheet.append(row);
      continue;
    }
    const b = el('button', 'mm-item' + (it.danger ? ' danger' : ''));
    if (it.icon) b.innerHTML = ICON(it.icon, 'ico sm');
    b.append(el('span', null, it.label));
    b.addEventListener('click', (ev) => { ev.stopPropagation(); sheet.remove(); it.run(); });
    sheet.append(b);
  }
  document.body.append(sheet);
  requestAnimationFrame(() => sheet.classList.add('open'));
  setTimeout(() => document.addEventListener('pointerdown', function off(ev) {
    if (!sheet.contains(ev.target)) { sheet.remove(); document.removeEventListener('pointerdown', off); }
  }), 0);
  return sheet;
}

/** ضغط مطوّل يفتح القائمة، والسحب لليمين يرد على الرسالة. */
function attachMsgGestures(node, msg, payload) {
  let timer = null;
  let startX = 0;
  let startY = 0;
  let swiped = false;
  const clear = () => { if (timer) { clearTimeout(timer); timer = null; } };
  node.addEventListener('pointerdown', (e) => {
    if (e.button && e.button !== 0) return;
    startX = e.clientX;
    startY = e.clientY;
    swiped = false;
    clear();
    timer = setTimeout(() => { timer = null; openMsgMenu(msg, payload); }, 480);
  });
  node.addEventListener('pointermove', (e) => {
    const dx = e.clientX - startX;
    const dy = e.clientY - startY;
    if (Math.abs(dy) > 16) { clear(); return; }
    if (!e.pointerType || e.pointerType === 'touch' || e.pointerType === 'pen') {
      if (dx > 52 && !swiped) {
        swiped = true;
        clear();
        startReply(msg, payload);
        if (navigator.vibrate) navigator.vibrate(12);
      }
      if (dx > 8) node.style.transform = 'translateX(' + Math.min(dx, 64) + 'px)';
    }
  });
  const end = () => { clear(); node.style.transform = ''; };
  node.addEventListener('pointerup', end);
  node.addEventListener('pointercancel', end);
  node.addEventListener('pointerleave', end);
  node.addEventListener('contextmenu', (e) => { e.preventDefault(); openMsgMenu(msg, payload); });
}

function openMsgMenu(msg, payload) {
  const mine = msg.senderId === S.me.id;
  const items = [];
  items.push({
    reacts: (emo) => {
      const map = reactionsFor(msg.id);
      toggleReaction(msg.id, emo, !!(map.get(emo) && map.get(emo).has(S.me.id)));
    },
  });
  if (!msg.deleted) items.push({ label: 'رد', icon: 'reply', run: () => startReply(msg, payload) });
  if (payload && payload.t === 'text') {
    items.push({
      label: 'نسخ',
      icon: 'copy',
      run: () => navigator.clipboard.writeText(payload.text).then(() => toast('اتنسخت')).catch(() => toast('مش قادر أنسخ', true)),
    });
  }
  if (payload && !msg.deleted) items.push({ label: 'تحويل', icon: 'forward', run: () => openForward(msg, payload) });
  items.push({
    label: S.starred.has(msg.id) ? 'إزالة النجمة' : 'تمييز بنجمة',
    icon: 'star',
    run: () => toggleStar(msg.id, !S.starred.has(msg.id)),
  });
  items.push({ label: 'معلومات', icon: 'info', run: () => openMsgInfo(msg) });
  items.push({ label: 'حذف', icon: 'trash', danger: true, run: () => askDelete(msg, payload) });
  openSheet(items);
}

function askDelete(msg, payload) {
  const mine = msg.senderId === S.me.id;
  const items = [{ label: 'حذف من عندي', icon: 'trash', run: () => deleteForMe(msg) }];
  if (mine && !msg.deleted) {
    items.push({ label: 'حذف للجميع', icon: 'trash', danger: true, run: () => deleteForAll(msg, payload) });
  }
  openSheet(items);
}

async function deleteForMe(msg) {
  try {
    await api('/api/messages/' + msg.id + '/delete', { method: 'POST', body: { scope: 'me' } });
    const node = document.querySelector('[data-msg="' + msg.id + '"]');
    if (node) node.remove();
    S.payloads.delete(msg.id);
    idbDel('msgs', msg.id).catch(() => {});
    toast('اتحذفت من عندك');
  } catch (e) { toast(e.message, true); }
}

async function deleteForAll(msg, payload) {
  try {
    await api('/api/messages/' + msg.id + '/delete', {
      method: 'POST',
      body: { scope: 'all', fileId: payload && payload.fileId },
    });
    paintDeleted(document.querySelector('[data-msg="' + msg.id + '"]'), true);
    S.payloads.delete(msg.id);
    idbDel('msgs', msg.id).catch(() => {});
    toast('اتحذفت للجميع');
  } catch (e) { toast(e.message, true); }
}

async function toggleStar(msgId, on) {
  try {
    await api('/api/messages/' + msgId + '/star', { method: 'POST', body: { on } });
    if (on) S.starred.add(msgId); else S.starred.delete(msgId);
    const node = document.querySelector('[data-msg="' + msgId + '"] .msg-meta');
    if (node) {
      const existing = node.querySelector('.star');
      if (on && !existing) {
        const s = el('span', 'tick star');
        s.innerHTML = ICON('star', 'ico sm');
        node.insertBefore(s, node.firstChild);
      } else if (!on && existing) existing.remove();
    }
    toast(on ? 'اتميزت بنجمة' : 'شلنا النجمة');
  } catch (e) { toast(e.message, true); }
}

async function openMsgInfo(msg) {
  try {
    const info = await api('/api/messages/' + msg.id + '/info');
    openModal((body) => {
      body.append(el('h3', null, 'معلومات الرسالة'));
      body.append(el('p', 'sub', 'اتبعتت ' + new Date(info.message.createdAt).toLocaleString('ar-EG')));
      if (info.message.deleted) body.append(el('p', 'muted small', 'الرسالة دي محذوفة للجميع.'));
      const list = el('div', 'info-list');
      if (!info.members.length) list.append(el('p', 'muted small', 'مفيش حد تاني في المحادثة.'));
      for (const m of info.members) {
        const row = el('div', 'info-row');
        row.append(el('div', 'avatar sm', initials(m.displayName)));
        const txt = el('div', 'info-text');
        txt.append(el('strong', null, m.displayName));
        txt.append(el('span', 'muted small', m.readAt ? 'قرأها ' + new Date(m.readAt).toLocaleString('ar-EG') : (m.online ? 'متصل — لسه مقراهاش' : 'وصلت — لسه مقراهاش')));
        row.append(txt);
        list.append(row);
      }
      body.append(list);
      const close = el('button', 'btn ghost full', 'تمام');
      close.addEventListener('click', closeModal);
      body.append(close);
    });
  } catch (e) { toast(e.message, true); }
}

/* ---------- تحويل ---------- */

function openForward(payload) {
  const convs = S.convs.filter((c) => !S.active || c.id !== S.active.id);
  openModal((body) => {
    body.append(el('h3', null, 'تحويل إلى'));
    if (!convs.length) body.append(el('p', 'muted small', 'مفيش محادثة تانية لسه.'));
    for (const conv of convs) {
      const row = el('div', 'conv');
      const av = el('div', 'avatar', initials(convTitle(conv)));
      const b = el('div', 'conv-body');
      b.append(el('strong', null, convTitle(conv)));
      row.append(av, b);
      row.addEventListener('click', () => doForward(payload, conv));
      body.append(row);
    }
    const cancel = el('button', 'btn ghost full', 'إلغاء');
    cancel.addEventListener('click', closeModal);
    body.append(cancel);
  });
}

async function doForward(payload, conv) {
  closeModal();
  const base = { forwarded: true, at: Date.now(), burn: false, ttl: 0 };
  try {
    if (payload.t === 'text') {
      await sendEncrypted(conv, { t: 'text', text: payload.text, ...base });
    } else {
      toast('بنعيد تشفير الملف…');
      const res = await fetch('/api/files/' + payload.fileId, { headers: { authorization: 'Bearer ' + S.token } });
      if (!res.ok) throw new Error('تعذر تحميل الملف');
      const bytes = new Uint8Array(await res.arrayBuffer());
      const plain = await C.decryptFile(payload.key, payload.iv, C.b64(bytes));
      const enc = await C.encryptFile(plain);
      const ctBytes = C.ub64(enc.ctB64);
      const { id } = await api('/api/files?convId=' + encodeURIComponent(conv.id), { method: 'POST', raw: ctBytes, body: ctBytes });
      await sendEncrypted(conv, { ...payload, fileId: id, key: enc.keyB64, iv: enc.iv, replyTo: undefined, ...base });
    }
    toast('اتحولت');
  } catch (e) { toast(e.message, true); }
}

/* ---------- خلفيات المحادثة ---------- */

const WALLPAPERS = [
  ['', 'افتراضي'], ['g1', 'أخضر ليلي'], ['g2', 'بني صحراوي'], ['g3', 'أزرق عميق'],
  ['g4', 'بنفسجي'], ['g5', 'رمادي'], ['g6', 'وردي هادي'],
];

function applyWallpaper(conv) {
  const box = $('#messages');
  if (!box) return;
  box.className = 'messages' + (conv && conv.wallpaper ? ' wall-' + conv.wallpaper : '');
}

const THEMES = [
  ['', 'أخضر DARK'], ['theme-blue', 'أزرق'], ['theme-purple', 'بنفسجي'], ['theme-rose', 'وردي'], ['theme-amber', 'عسلي'],
];

function applyTheme2(name) {
  document.documentElement.dataset.themeAccent = name || '';
  localStorage.setItem('dark.accent', name || '');
}

function openWallpaperPicker(conv) {
  openModal((body) => {
    body.append(el('h3', null, 'خلفية المحادثة'));
    const grid = el('div', 'wall-grid');
    for (const [key, label] of WALLPAPERS) {
      const cell = el('button', 'wall-cell' + (key ? ' wall-' + key : '') + ((conv.wallpaper || '') === key ? ' selected' : ''), label);
      cell.addEventListener('click', async () => {
        await setConvState(conv, { wallpaper: key || null });
        applyWallpaper(conv);
        closeModal();
      });
      grid.append(cell);
    }
    body.append(grid);
    body.append(el('h3', null, 'ثيم التطبيق'));
    const themes = el('div', 'wall-grid');
    for (const [key, label] of THEMES) {
      const cell = el('button', 'wall-cell' + (key ? ' ' + key : '') + ((localStorage.getItem('dark.accent') || '') === key ? ' selected' : ''), label);
      cell.addEventListener('click', () => {
        applyTheme2(key);
        themes.querySelectorAll('.wall-cell').forEach((n) => n.classList.remove('selected'));
        cell.classList.add('selected');
      });
      themes.append(cell);
    }
    body.append(themes);
    const cancel = el('button', 'btn ghost full', 'تمام');
    cancel.addEventListener('click', closeModal);
    body.append(cancel);
  });
}

/* ---------- حالة المحادثة: تثبيت / أرشفة / كتم / مسح ---------- */

async function setConvState(conv, patch) {
  try {
    const { state } = await api('/api/conversations/' + encodeURIComponent(conv.id) + '/state', { method: 'POST', body: patch });
    Object.assign(conv, state);
    if (S.active && S.active.id === conv.id) Object.assign(S.active, state);
    renderConvList();
    if (patch.pinned !== undefined) toast(patch.pinned ? 'اتثبتت' : 'اتشالت من المثبتة');
    if (patch.archived !== undefined) toast(patch.archived ? 'اتأرشفت' : 'خرجت من المؤرشفة');
    if (patch.mutedUntil !== undefined) toast(state.mutedUntil ? 'الإشعارات مكتومة' : 'الإشعارات رجعت');
  } catch (e) { toast(e.message, true); }
}

function openMuteMenu(conv) {
  const muted = conv.mutedUntil && (conv.mutedUntil < 0 || conv.mutedUntil > Date.now());
  openSheet([
    { label: 'كتم 8 ساعات', icon: 'bell-off', run: () => setConvState(conv, { mutedUntil: Date.now() + 8 * 3600 * 1000 }) },
    { label: 'كتم أسبوع', icon: 'bell-off', run: () => setConvState(conv, { mutedUntil: Date.now() + 7 * 24 * 3600 * 1000 }) },
    { label: 'كتم دائم', icon: 'bell-off', run: () => setConvState(conv, { mutedUntil: -1 }) },
    ...(muted ? [{ label: 'إلغاء الكتم', icon: 'bell', run: () => setConvState(conv, { mutedUntil: 0 }) }] : []),
  ]);
}

function openChatMenu() {
  const conv = S.active;
  if (!conv) return;
  const muted = conv.mutedUntil && (conv.mutedUntil < 0 || conv.mutedUntil > Date.now());
  openSheet([
    { label: muted ? 'الكتم' : 'كتم الإشعارات', icon: 'bell', run: () => openMuteMenu(conv) },
    { label: conv.archived ? 'إلغاء الأرشفة' : 'أرشفة المحادثة', icon: 'archive', run: () => setConvState(conv, { archived: !conv.archived }) },
    { label: conv.pinned ? 'إلغاء التثبيت' : 'تثبيت المحادثة', icon: 'pin', run: () => setConvState(conv, { pinned: !conv.pinned }) },
    { label: 'الخلفية والثيم', icon: 'image', run: () => openWallpaperPicker(conv) },
    { label: 'المعرض', icon: 'file', run: () => openGallery(conv) },
    { label: 'الرسائل المميزة', icon: 'star', run: () => openStarred(conv) },
    ...(conv.type === 'group' ? [{ label: 'أعضاء المجموعة', icon: 'users', run: () => openGroupInfo(conv) }] : []),
    { label: 'تصويت', icon: 'info', run: () => createPoll() },
    { label: 'مشاركة جهة اتصال', icon: 'userplus', run: () => pickContact() },
    { label: 'مشاركة الموقع', icon: 'pin', run: () => shareLocation() },
    { label: 'تصدير المحادثة', icon: 'copy', run: () => exportChat(conv) },
    { label: 'مسح المحادثة', icon: 'trash', danger: true, run: () => confirmClear(conv) },
  ]);
}

function openConvMenu(conv) {
  const muted = conv.mutedUntil && (conv.mutedUntil < 0 || conv.mutedUntil > Date.now());
  openSheet([
    { label: conv.pinned ? 'إلغاء التثبيت' : 'تثبيت', icon: 'pin', run: () => setConvState(conv, { pinned: !conv.pinned }) },
    { label: conv.archived ? 'إلغاء الأرشفة' : 'أرشفة', icon: 'archive', run: () => setConvState(conv, { archived: !conv.archived }) },
    { label: muted ? 'إلغاء الكتم' : 'كتم', icon: 'bell', run: () => openMuteMenu(conv) },
    { label: 'مسح المحادثة', icon: 'trash', danger: true, run: () => confirmClear(conv) },
  ]);
}

function confirmClear(conv) {
  openModal((body) => {
    body.append(el('h3', null, 'مسح المحادثة؟'));
    body.append(el('p', 'sub', 'هتتشال من عندك إنت بس، والطرف التاني بيفضل عنده نسخته. لما الطرفين يمسحوا، السيرفر بيمسح النسخ المشفرة خلاص.'));
    const yes = el('button', 'btn danger full', 'امسح');
    yes.addEventListener('click', async () => {
      try {
        await api('/api/conversations/' + encodeURIComponent(conv.id) + '/clear', { method: 'POST', body: {} });
        if (S.active && S.active.id === conv.id) {
          $('#messages').innerHTML = '';
          S.rendered.clear();
          S.payloads.clear();
          S.lastByConv.delete(conv.id);
          S.lastDay = null;
        }
        closeModal();
        await refreshConvs();
        toast('اتمسحت');
      } catch (e) { toast(e.message, true); }
    });
    const no = el('button', 'btn ghost full', 'إلغاء');
    no.addEventListener('click', closeModal);
    body.append(yes, no);
  });
}

function openStarred(conv) {
  const ids = [...S.starred];
  openModal((body) => {
    body.append(el('h3', null, 'الرسائل المميزة'));
    if (!ids.length) body.append(el('p', 'muted small', 'مفيش رسائل مميزة بنجمة لسه. اضغط مطوّل على أي رسالة واختار «تمييز بنجمة».'));
    for (const id of ids) {
      const p = S.payloads.get(id);
      if (!p) continue;
      const row = el('div', 'star-row');
      row.append(el('div', 'muted small', p.t === 'text' ? String(p.text || '').slice(0, 90) : p.t === 'voice' ? '🎤 رسالة صوتية' : '📎 ' + (p.name || 'ملف')));
      row.addEventListener('click', () => { closeModal(); scrollToMsg(id); });
      body.append(row);
    }
    const close = el('button', 'btn ghost full', 'تمام');
    close.addEventListener('click', closeModal);
    body.append(close);
  });
}

/* ================= جهة اتصال وموقع ================= */

function renderContact(payload) {
  const wrap = el('div', 'card contact-card');
  const av = el('div', 'avatar', initials(payload.name || '؟'));
  const body = el('div', 'card-body');
  body.append(el('strong', null, payload.name || 'جهة اتصال'));
  body.append(el('div', 'muted small', 'جهة اتصال على DARK'));
  wrap.append(av, body);
  const go = el('button', 'btn ghost sm', 'محادثة');
  go.addEventListener('click', async (e) => {
    e.stopPropagation();
    try {
      const { conversation } = await api('/api/conversations/direct', { method: 'POST', body: { peerId: payload.userId } });
      await refreshConvs();
      await openConv(conversation.id);
    } catch (err) { toast(err.message, true); }
  });
  wrap.append(go);
  return wrap;
}

function renderLocation(payload) {
  const wrap = el('div', 'card location-card');
  wrap.append(el('div', 'muted small', '📍 موقع'));
  wrap.append(el('strong', null, payload.label || `${Number(payload.lat).toFixed(4)}, ${Number(payload.lon).toFixed(4)}`));
  const link = el('a', 'btn ghost sm', 'افتح في الخريطة');
  link.href = `https://www.google.com/maps?q=${Number(payload.lat)},${Number(payload.lon)}`;
  link.target = '_blank';
  link.rel = 'noopener';
  link.addEventListener('click', (e) => e.stopPropagation());
  wrap.append(link);
  return wrap;
}

function pickContact() {
  openModal((body) => {
    body.append(el('h3', null, 'مشاركة جهة اتصال'));
    if (!S.users.length) body.append(el('p', 'muted small', 'مفيش مستخدمين تانيين لسه.'));
    for (const u of S.users) {
      const row = el('div', 'conv');
      row.append(el('div', 'avatar', initials(u.displayName)));
      const b = el('div', 'conv-body');
      b.append(el('strong', null, u.displayName));
      row.append(b);
      row.addEventListener('click', async () => {
        closeModal();
        try {
          await sendEncrypted(S.active, { t: 'contact', name: u.displayName, userId: u.id, at: Date.now() });
        } catch (e) { toast(e.message, true); }
      });
      body.append(row);
    }
    const cancel = el('button', 'btn ghost full', 'إلغاء');
    cancel.addEventListener('click', closeModal);
    body.append(cancel);
  });
}

function shareLocation() {
  if (!navigator.geolocation) return toast('المتصفح مش بيدعم الموقع', true);
  toast('بنجيب موقعك…');
  navigator.geolocation.getCurrentPosition(async (pos) => {
    try {
      await sendEncrypted(S.active, {
        t: 'location',
        lat: pos.coords.latitude,
        lon: pos.coords.longitude,
        at: Date.now(),
      });
    } catch (e) { toast(e.message, true); }
  }, (err) => toast('مش قادر أجيب الموقع: ' + err.message, true), { timeout: 15000 });
}

/* ================= المعرض وعارض الصور ================= */

async function fileUrl(payload) {
  const res = await fetch('/api/files/' + payload.fileId, { headers: { authorization: 'Bearer ' + S.token } });
  if (!res.ok) throw new Error('تعذر تحميل الملف');
  const bytes = new Uint8Array(await res.arrayBuffer());
  const plain = await C.decryptFile(payload.key, payload.iv, C.b64(bytes));
  return URL.createObjectURL(new Blob([plain], { type: payload.mime || 'application/octet-stream' }));
}

function openViewer(url, caption) {
  const wrap = el('div', 'viewer');
  const img = el('img');
  img.src = url;
  img.alt = caption || '';
  wrap.append(img);
  const close = el('button', 'viewer-close', '✕');
  close.addEventListener('click', () => wrap.remove());
  wrap.append(close);
  let scale = 1;
  let tx = 0;
  let ty = 0;
  let drag = null;
  const paint = () => { img.style.transform = `translate(${tx}px,${ty}px) scale(${scale})`; };
  wrap.addEventListener('wheel', (e) => {
    e.preventDefault();
    scale = Math.min(6, Math.max(1, scale - e.deltaY * 0.002));
    if (scale === 1) { tx = 0; ty = 0; }
    paint();
  }, { passive: false });
  wrap.addEventListener('pointerdown', (e) => { drag = { x: e.clientX - tx, y: e.clientY - ty }; });
  wrap.addEventListener('pointermove', (e) => {
    if (!drag) return;
    tx = e.clientX - drag.x;
    ty = e.clientY - drag.y;
    paint();
  });
  wrap.addEventListener('pointerup', () => { drag = null; });
  wrap.addEventListener('pointerleave', () => { drag = null; });
  let lastDist = 0;
  wrap.addEventListener('touchmove', (e) => {
    if (e.touches.length !== 2) return;
    e.preventDefault();
    const d = Math.hypot(e.touches[0].clientX - e.touches[1].clientX, e.touches[0].clientY - e.touches[1].clientY);
    if (lastDist) {
      scale = Math.min(6, Math.max(1, scale * (d / lastDist)));
      paint();
    }
    lastDist = d;
  }, { passive: false });
  wrap.addEventListener('touchend', () => { lastDist = 0; });
  document.body.append(wrap);
}

function openGallery(conv) {
  const items = [];
  for (const [id, p] of S.payloads) {
    if (!p || (p.t !== 'file' && p.t !== 'voice')) continue;
    if (!S.rendered.has(id)) continue;
    items.push([id, p]);
  }
  openModal((body) => {
    body.append(el('h3', null, 'معرض المحادثة'));
    if (!items.length) body.append(el('p', 'muted small', 'مفيش ملفات أو رسائل صوتية في المحادثة دي.'));
    const grid = el('div', 'gallery-grid');
    for (const [id, p] of items) {
      const isImage = (p.mime || '').startsWith('image/');
      const cell = el('button', 'gallery-cell');
      if (isImage) {
        cell.append(el('div', 'gallery-ph', '🖼'));
        fileUrl(p).then((u) => { cell.innerHTML = ''; const img = el('img'); img.src = u; cell.append(img); }).catch(() => {});
        cell.addEventListener('click', async () => {
          try { openViewer(await fileUrl(p), p.name || ''); } catch (e) { toast(e.message, true); }
        });
      } else {
        cell.append(el('div', 'gallery-ph', p.t === 'voice' ? '🎤' : '📎'));
        cell.append(el('span', 'small', (p.name || (p.t === 'voice' ? 'رسالة صوتية' : 'ملف')).slice(0, 18)));
        cell.addEventListener('click', () => { closeModal(); scrollToMsg(id); });
      }
      grid.append(cell);
    }
    body.append(grid);
    const close = el('button', 'btn ghost full', 'تمام');
    close.addEventListener('click', closeModal);
    body.append(close);
  });
}

/* ================= تصدير المحادثة ================= */

function exportChat(conv) {
  const lines = [];
  lines.push('DARK — تصدير محادثة: ' + convTitle(conv));
  lines.push('تاريخ التصدير: ' + new Date().toLocaleString('ar-EG'));
  lines.push('عدد الرسائل: ' + S.rendered.size);
  lines.push('');
  const nodes = [...document.querySelectorAll('#messages .msg')];
  for (const node of nodes) {
    const id = node.dataset.msg;
    const p = S.payloads.get(id);
    const time = node.querySelector('.msg-meta span') ? node.querySelector('.msg-meta span').textContent : '';
    if (node.dataset.deleted === '1') { lines.push(`[${time}] (رسالة محذوفة)`); continue; }
    if (!p) continue;
    if (p.t === 'text') lines.push(`[${time}] ${p.text}`);
    else if (p.t === 'voice') lines.push(`[${time}] 🎤 رسالة صوتية (${fmtDur(p.dur || 0)})`);
    else if (p.t === 'file') lines.push(`[${time}] 📎 ${p.name || 'ملف'} (${fmtBytes(p.size || 0)})`);
    else if (p.t === 'contact') lines.push(`[${time}] 👤 جهة اتصال: ${p.name}`);
    else if (p.t === 'location') lines.push(`[${time}] 📍 موقع: ${p.lat}, ${p.lon}`);
  }
  const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'dark-' + convTitle(conv).replace(/[^\w\u0600-\u06FF-]+/g, '_').slice(0, 30) + '.txt';
  document.body.append(a);
  a.click();
  a.remove();
  toast('اتصدّرت المحادثة');
}

/* ================= نسخة احتياطية للمفاتيح ================= */

async function saveIdentity(identity) {
  await idbSet('keys', 'identity', {
    dhPrivateKey: identity.dhPrivateKey,
    signPrivateKey: identity.signPrivateKey,
    dhPub: identity.dhPub,
    signPub: identity.signPub,
    dhPriv: identity.dhPriv || null,
    signPriv: identity.signPriv || null,
  });
}

/** Shown before a brand-new key is generated on a surface that has none. */
function askNewSurface() {
  return new Promise((resolve) => {
    openModal((body) => {
      body.append(el('h3', null, 'الجهاز ده مافيهوش مفاتيح حسابك'));
      body.append(el('p', 'sub', 'مفاتيح التشفير مش على السيرفر، فهي مش موجودة هنا. لو كمّلت بمفاتيح جديدة، الرسايل القديمة مش هتتقرأ على الجهاز ده ولا على غيره.'));
      const restore = el('button', 'btn primary full', 'عندي نسخة احتياطية — استرجعها');
      restore.addEventListener('click', () => { closeModal(); resolve('restore'); });
      const fresh = el('button', 'btn ghost full', 'كمّل بمفاتيح جديدة');
      fresh.addEventListener('click', () => { closeModal(); resolve('new'); });
      body.append(restore, fresh);
    });
  });
}

async function readStoreAll(store) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const out = [];
    const rq = db.transaction(store, 'readonly').objectStore(store).openCursor();
    rq.onsuccess = () => {
      const cur = rq.result;
      if (cur) { out.push([cur.key, cur.value]); cur.continue(); } else resolve(out);
    };
    rq.onerror = () => reject(rq.error);
  });
}

async function collectBackup() {
  const identity = S.identity || (await idbGet('keys', 'identity'));
  if (!identity || !identity.dhPriv) {
    throw new Error('المفاتيح على الجهاز ده اتعملت بنسخة قديمة ومش قابلة للتصدير. اعمل «ترقية المفاتيح» الأول.');
  }
  return {
    v: 1,
    createdAt: Date.now(),
    account: { id: S.me.id, displayName: S.me.displayName, email: S.me.email || null },
    identity: { dhPriv: identity.dhPriv, signPriv: identity.signPriv, dhPub: identity.dhPub, signPub: identity.signPub },
    sessions: await readStoreAll('sessions'),
    groups: await readStoreAll('groups'),
  };
}

function downloadJson(obj, filename) {
  const blob = new Blob([JSON.stringify(obj)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
}

function openKeyBackup() {
  const ok = S.keysBackupable;
  openModal((body) => {
    body.append(el('h3', null, 'نسخة احتياطية للمفاتيح'));
    body.append(el('p', 'sub', ok
      ? 'المفاتيح بتتخزن مشفّرة بكلمة سر إنت تختارها، والسيرفر مش بيشوفها. بيها تقدر تفتح حسابك على جهاز جديد وتقرأ رسايلك القديمة.'
      : 'المفاتيح على الجهاز ده اتعملت بنسخة أقدم من التطبيق ومش ممكن تتصدّر. تقدر تعمل ترقية للمفاتيح، وبعدها النسخة الاحتياطية تشتغل — بس الرسايل القديمة هتفضل متقروءة على الجهاز ده بس.'));
    if (ok) {
      const exp = el('button', 'btn primary full', 'تصدير نسخة');
      exp.addEventListener('click', () => { closeModal(); exportKeysFlow(); });
      body.append(exp);
    } else {
      const up = el('button', 'btn primary full', 'ترقية المفاتيح');
      up.addEventListener('click', () => { closeModal(); upgradeKeysFlow(); });
      body.append(up);
    }
    const rest = el('button', 'btn ghost full', 'استرجاع من ملف');
    rest.addEventListener('click', () => { closeModal(); restoreKeysFlow(); });
    body.append(rest);
    const close = el('button', 'btn ghost full', 'إغلاق');
    close.addEventListener('click', closeModal);
    body.append(close);
  });
}

function exportKeysFlow() {
  openModal((body) => {
    body.append(el('h3', null, 'كلمة سر للنسخة'));
    body.append(el('p', 'sub', 'اختار كلمة سر قوية. من غيرها الملف مفتوحش، ومحدش يقدر يسترجعها لك.'));
    const f = el('label', 'field');
    f.append(el('span', null, 'كلمة السر'));
    const pass = el('input');
    pass.type = 'password';
    f.append(pass);
    const f2 = el('label', 'field');
    f2.append(el('span', null, 'تأكيد كلمة السر'));
    const pass2 = el('input');
    pass2.type = 'password';
    f2.append(pass2);
    const go = el('button', 'btn primary full', 'صدّر');
    go.addEventListener('click', async () => {
      if (pass.value.length < 8) return toast('كلمة السر 8 حروف على الأقل', true);
      if (pass.value !== pass2.value) return toast('كلمتا السر مش زي بعض', true);
      try {
        toast('بنشفّر النسخة…');
        const bundle = await collectBackup();
        const enc = await C.encryptBackup(bundle, pass.value);
        downloadJson(enc, 'dark-keys-' + new Date().toISOString().slice(0, 10) + '.json');
        closeModal();
        toast('النسخة اتنزلت. خزّنها في مكان آمن.');
      } catch (e) { toast(e.message, true); }
    });
    body.append(f, f2, go);
    const cancel = el('button', 'btn ghost full', 'إلغاء');
    cancel.addEventListener('click', closeModal);
    body.append(cancel);
  });
}

async function restoreKeysFlow() {
  return new Promise((resolve) => {
    openModal((body) => {
      body.append(el('h3', null, 'استرجاع المفاتيح'));
      body.append(el('p', 'sub', 'اختار ملف النسخة الاحتياطية واكتب كلمة السر. ده هيستبدل مفاتيح الجهاز ده بمفاتيح النسخة.'));
      const f = el('label', 'field');
      f.append(el('span', null, 'ملف النسخة'));
      const file = el('input');
      file.type = 'file';
      file.accept = '.json,application/json';
      f.append(file);
      const f2 = el('label', 'field');
      f2.append(el('span', null, 'كلمة السر'));
      const pass = el('input');
      pass.type = 'password';
      f2.append(pass);
      const go = el('button', 'btn primary full', 'استرجع');
      go.addEventListener('click', async () => {
        try {
          const chosen = file.files && file.files[0];
          if (!chosen) return toast('اختار ملف النسخة', true);
          const text = await chosen.text();
          const blob = JSON.parse(text);
          const bundle = await C.decryptBackup(blob, pass.value);
          const identity = await C.importIdentityFromBackup(bundle.identity);
          await saveIdentity(identity);
          for (const [k, v] of bundle.sessions || []) await idbSet('sessions', k, v);
          for (const [k, v] of bundle.groups || []) await idbSet('groups', k, v);
          await api('/api/identity', { method: 'POST', body: { identityPub: identity.dhPub, signPub: identity.signPub } });
          closeModal();
          toast('المفاتيح رجعت. بنعيد تحميل التطبيق…');
          setTimeout(() => location.reload(), 900);
          resolve(true);
        } catch (e) {
          toast(e.message, true);
          resolve(false);
        }
      });
      body.append(f, f2, go);
      const cancel = el('button', 'btn ghost full', 'إلغاء');
      cancel.addEventListener('click', () => { closeModal(); resolve(false); });
      body.append(cancel);
    });
  });
}

function upgradeKeysFlow() {
  openModal((body) => {
    body.append(el('h3', null, 'ترقية المفاتيح'));
    body.append(el('p', 'sub', 'هنعمل مفتاح جديد على الجهاز ده يسمح بالنسخ الاحتياطي. الرسايل القديمة هتفضل متقروءة هنا من الكاش، لكن أي جهاز جديد هيعتمد على النسخة الاحتياطية الجديدة.'));
    const go = el('button', 'btn primary full', 'اعمل الترقية');
    go.addEventListener('click', async () => {
      try {
        const identity = await C.generateIdentity();
        await saveIdentity(identity);
        await api('/api/identity', { method: 'POST', body: { identityPub: identity.dhPub, signPub: identity.signPub } });
        S.identity = identity;
        S.keysBackupable = true;
        S.me.identityPub = identity.dhPub;
        closeModal();
        toast('المفاتيح اتحدّثت. تقدر تصدّر نسخة احتياطية دلوقتي.');
      } catch (e) { toast(e.message, true); }
    });
    const cancel = el('button', 'btn ghost full', 'إلغاء');
    cancel.addEventListener('click', closeModal);
    body.append(go, cancel);
  });
}

/* ================= الحالات (24 ساعة) ================= */

const STATUS_BGS = ['g1', 'g2', 'g3', 'g4', 'g5', 'g6'];

async function refreshStatuses() {
  try {
    const data = await api('/api/statuses');
    S.statuses = data;
    renderStatusBar();
  } catch { /* offline: keep what we have */ }
}

function renderStatusBar() {
  const bar = document.querySelector('#status-bar');
  if (!bar) return;
  bar.innerHTML = '';
  const mine = S.statuses.mine || [];
  const self = el('button', 'status-item');
  const selfRing = el('div', 'status-ring' + (mine.length ? ' mine' : ' add'));
  const selfAv = el('div', 'avatar sm', initials(S.me.displayName));
  if (S.me.avatarColor) selfAv.style.background = S.me.avatarColor;
  selfRing.append(selfAv);
  if (!mine.length) selfRing.append(el('span', 'status-plus', '+'));
  self.append(selfRing);
  self.append(el('span', 'status-name', 'حالتي'));
  self.addEventListener('click', () => {
    if (!mine.length) { composeStatus(); return; }
    openSheet([
      { label: 'حالة جديدة', icon: 'plus', run: () => composeStatus() },
      { label: 'شوف حالتي', icon: 'user', run: () => openStatusViewer({ self: true }) },
    ]);
  });
  bar.append(self);

  for (const author of S.statuses.others || []) {
    const item = el('button', 'status-item');
    const unseen = author.items.some((i) => !i.seen);
    const ring = el('div', 'status-ring' + (unseen ? '' : ' seen'));
    const av = el('div', 'avatar sm', initials(author.displayName));
    if (author.avatarColor) av.style.background = author.avatarColor;
    ring.append(av);
    item.append(ring);
    item.append(el('span', 'status-name', author.displayName.split(' ')[0]));
    item.addEventListener('click', () => openStatusViewer({ author }));
    bar.append(item);
  }
}

async function composeStatus() {
  openModal((body) => {
    body.append(el('h3', null, 'حالة جديدة'));
    body.append(el('p', 'sub', 'بتتشال لوحدها بعد 24 ساعة، وبتتشفر لكل واحد من أصحابك على حدة.'));
    const ta = el('textarea');
    ta.rows = 3;
    ta.placeholder = 'اكتب حالتك…';
    body.append(ta);
    let bg = STATUS_BGS[0];
    const grid = el('div', 'wall-grid');
    for (const key of STATUS_BGS) {
      const cell = el('button', 'wall-cell wall-' + key + (key === bg ? ' selected' : ''), '');
      cell.addEventListener('click', () => {
        bg = key;
        grid.querySelectorAll('.wall-cell').forEach((n) => n.classList.remove('selected'));
        cell.classList.add('selected');
      });
      grid.append(cell);
    }
    body.append(grid);
    const go = el('button', 'btn primary full', 'انشر الحالة');
    go.addEventListener('click', async () => {
      const text = ta.value.trim();
      if (!text) return toast('اكتب حاجة الأول', true);
      go.disabled = true;
      try {
        const payload = { t: 'text', text, bg, at: Date.now() };
        const items = [];
        for (const u of S.users) {
          const env = await C.sealMessage({
            identityPrivKey: S.identity.dhPrivateKey,
            peerIdentityPub: u.identityPub,
            convId: 'status',
            payload,
          });
          const sig = await C.signMessage(S.identity.signPrivateKey, C.sealAad('status', env.header.epk));
          items.push({ userId: u.id, header: env.header, iv: env.iv, ct: env.ct, sig });
        }
        await api('/api/statuses', { method: 'POST', body: { kind: 'text', bg, items } });
        closeModal();
        await refreshStatuses();
        toast('الحالة اتنشرت');
      } catch (e) {
        toast(e.message, true);
      } finally { go.disabled = false; }
    });
    const cancel = el('button', 'btn ghost full', 'إلغاء');
    cancel.addEventListener('click', closeModal);
    body.append(go, cancel);
  });
}

let statusTimer = null;

async function openStatusViewer({ author, self }) {
  const list = self
    ? (S.statuses.mine || []).map((m) => ({ id: m.id, kind: m.kind, bg: m.bg, mine: true }))
    : (author.items || []).map((i) => ({ ...i, mine: false }));
  if (!list.length) return;
  let index = 0;
  const wrap = el('div', 'status-viewer');
  const bars = el('div', 'status-bars');
  wrap.append(bars);
  const close = el('button', 'status-close', '✕');
  close.addEventListener('click', () => { clearTimeout(statusTimer); wrap.remove(); });
  wrap.append(close);
  const stage = el('div', 'status-stage');
  wrap.append(stage);

  const show = async () => {
    clearTimeout(statusTimer);
    bars.innerHTML = '';
    for (let i = 0; i < list.length; i += 1) {
      const seg = el('span', 'status-seg');
      if (i < index) seg.classList.add('done');
      if (i === index) seg.classList.add('active');
      bars.append(seg);
    }
    stage.className = 'status-stage wall-' + (list[index].bg || 'g1');
    stage.innerHTML = '';
    const item = list[index];
    if (self) {
      const mineItem = (S.statuses.mine || []).find((m) => m.id === item.id);
      const views = ((S.statuses.mineViews || []).find((v) => v.id === item.id) || {}).views || [];
      stage.append(el('div', 'status-text', 'حالتك — شاهدها ' + views.length));
      if (mineItem) stage.append(el('div', 'status-when', new Date(mineItem.createdAt).toLocaleString('ar-EG')));
    } else {
      try {
        const payload = await C.openSealed({
          identityPrivKey: S.identity.dhPrivateKey,
          convId: 'status',
          header: item.header,
          iv: item.iv,
          ct: item.ct,
        });
        stage.append(el('div', 'status-text', payload.text || ''));
        if (!item.seen) await api('/api/statuses/' + item.id + '/view', { method: 'POST', body: {} });
      } catch {
        stage.append(el('div', 'status-text', 'تعذر فك تشفير الحالة'));
      }
    }
    statusTimer = setTimeout(() => {
      if (index + 1 < list.length) { index += 1; show(); }
      else wrap.remove();
    }, 5000);
  };
  stage.addEventListener('click', () => {
    if (index + 1 < list.length) { index += 1; show(); } else wrap.remove();
  });
  document.body.append(wrap);
  show();
}

/* ================= قوائم البث ================= */

async function refreshBroadcasts() {
  try {
    const { lists } = await api('/api/broadcasts');
    S.broadcasts = lists;
  } catch { S.broadcasts = []; }
}

function openBroadcasts() {
  openModal((body) => {
    body.append(el('h3', null, 'قوائم البث'));
    body.append(el('p', 'sub', 'قائمة بث بتوصل رسالتك لكل عضو على حدة، كل واحد في محادثته المشفّرة.'));
    const lists = S.broadcasts || [];
    if (!lists.length) body.append(el('p', 'muted small', 'مفيش قوائم لسه. اعمل واحدة واختار الأعضاء.'));
    for (const list of lists) {
      const row = el('div', 'member-row');
      const av = el('div', 'avatar sm', String(list.members.length));
      const txt = el('div', 'info-text');
      txt.append(el('strong', null, list.name));
      txt.append(el('span', 'muted small', list.members.length + ' أعضاء'));
      row.append(av, txt);
      const acts = el('div', 'member-actions');
      const send = el('button', 'btn ghost sm', 'ابعت');
      send.addEventListener('click', () => { closeModal(); openBroadcastComposer(list); });
      const del = el('button', 'btn ghost sm danger', 'حذف');
      del.addEventListener('click', async () => {
        try {
          await api('/api/broadcasts/' + list.id, { method: 'DELETE' });
          await refreshBroadcasts();
          closeModal();
          openBroadcasts();
          toast('القائمة اتحذفت');
        } catch (e) { toast(e.message, true); }
      });
      acts.append(send, del);
      row.append(acts);
      body.append(row);
    }
    const create = el('button', 'btn primary full', 'قائمة جديدة');
    create.addEventListener('click', () => { closeModal(); openBroadcastCreate(); });
    body.append(create);
    const close = el('button', 'btn ghost full', 'إغلاق');
    close.addEventListener('click', closeModal);
    body.append(close);
  });
}

function openBroadcastCreate() {
  const chosen = new Set();
  openModal((body) => {
    body.append(el('h3', null, 'قائمة بث جديدة'));
    const f = el('label', 'field');
    f.append(el('span', null, 'اسم القائمة'));
    const nameInput = el('input');
    nameInput.placeholder = 'مثلاً: الصحاب';
    f.append(nameInput);
    body.append(f);
    if (!S.users.length) body.append(el('p', 'muted small', 'مفيش مستخدمين تانيين لسه.'));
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
    const go = el('button', 'btn primary full', 'إنشاء القائمة');
    go.addEventListener('click', async () => {
      if (!chosen.size) return toast('اختار عضو واحد على الأقل', true);
      try {
        await api('/api/broadcasts', { method: 'POST', body: { name: nameInput.value.trim(), memberIds: [...chosen] } });
        await refreshBroadcasts();
        closeModal();
        openBroadcasts();
        toast('القائمة اتعملت');
      } catch (e) { toast(e.message, true); }
    });
    const cancel = el('button', 'btn ghost full', 'إلغاء');
    cancel.addEventListener('click', closeModal);
    body.append(go, cancel);
  });
}

function openBroadcastComposer(list) {
  openModal((body) => {
    body.append(el('h3', null, 'بث لـ ' + list.name));
    body.append(el('p', 'sub', 'هتوصل لكل عضو في محادثة مشفّرة لوحده: ' + list.members.map((m) => m.displayName).join('، ')));
    const f = el('label', 'field');
    f.append(el('span', null, 'الرسالة'));
    const input = el('textarea');
    input.rows = 3;
    f.append(input);
    const go = el('button', 'btn primary full', 'ابعت للكل');
    go.addEventListener('click', async () => {
      const text = input.value.trim();
      if (!text) return toast('اكتب رسالة', true);
      go.disabled = true;
      let sent = 0;
      try {
        for (const m of list.members) {
          const { conversation } = await api('/api/conversations/direct', { method: 'POST', body: { peerId: m.id } });
          await sendEncrypted(conversation, { t: 'text', text, broadcast: list.name, at: Date.now() });
          sent += 1;
        }
        closeModal();
        await refreshConvs();
        toast('اتبعتت لـ ' + sent + ' عضو');
      } catch (e) {
        toast('اتبعتت لـ ' + sent + ' وفشلت واحدة: ' + e.message, true);
      } finally { go.disabled = false; }
    });
    const cancel = el('button', 'btn ghost full', 'إلغاء');
    cancel.addEventListener('click', closeModal);
    body.append(f, go, cancel);
  });
}

/* ================= إدارة المجموعة ================= */

function openGroupInfo(conv) {
  const amAdmin = conv.myRole === 'admin';
  openModal((body) => {
    body.append(el('h3', null, conv.name || 'المجموعة'));
    body.append(el('p', 'sub', `${conv.members.length} أعضاء · ${amAdmin ? 'إنت مشرف' : 'عضو'}`));
    const list = el('div', 'info-list');
    for (const m of conv.members) {
      const row = el('div', 'member-row');
      row.append(el('div', 'avatar sm', initials(m.displayName)));
      const txt = el('div', 'info-text');
      txt.append(el('strong', null, m.displayName + (m.id === S.me.id ? ' (إنت)' : '')));
      txt.append(el('span', 'muted small', m.role === 'admin' ? 'مشرف' : (m.online ? 'متصل' : 'عضو')));
      row.append(txt);
      if (amAdmin && m.id !== S.me.id) {
        const acts = el('div', 'member-actions');
        const promote = el('button', 'btn ghost sm', m.role === 'admin' ? 'تنزيل' : 'ترقية');
        promote.addEventListener('click', async () => {
          try {
            await api(`/api/groups/${conv.id}/admins`, { method: 'POST', body: { userId: m.id, admin: m.role !== 'admin' } });
            closeModal();
            await refreshConvs();
            toast(m.role === 'admin' ? 'اتنزّل لعضو' : 'بقى مشرف');
          } catch (e) { toast(e.message, true); }
        });
        const remove = el('button', 'btn ghost sm danger', 'إزالة');
        remove.addEventListener('click', async () => {
          try {
            await api(`/api/groups/${conv.id}/remove`, { method: 'POST', body: { userId: m.id } });
            closeModal();
            await refreshConvs();
            toast('اتشال من المجموعة');
          } catch (e) { toast(e.message, true); }
        });
        acts.append(promote, remove);
        row.append(acts);
      }
      list.append(row);
    }
    body.append(list);
    if (amAdmin) {
      const add = el('button', 'btn primary full', 'إضافة عضو');
      add.addEventListener('click', () => { closeModal(); $('#btn-add-member').click(); });
      body.append(add);
    }
    const close = el('button', 'btn ghost full', 'إغلاق');
    close.addEventListener('click', closeModal);
    body.append(close);
  });
}

/* ================= تصويتات ================= */

function pollVotes(pollId) {
  if (!S.polls.has(pollId)) S.polls.set(pollId, new Map());
  return S.polls.get(pollId);
}

function applyVote(msg, payload) {
  const votes = pollVotes(payload.poll);
  for (const [choice, set] of votes) {
    if (set.has(msg.senderId)) {
      set.delete(msg.senderId);
      if (!set.size) votes.delete(choice);
    }
  }
  const set = new Set(votes.get(payload.choice) || []);
  set.add(msg.senderId);
  votes.set(payload.choice, set);
  paintPoll(payload.poll);
}

function paintPoll(pollId) {
  const node = document.querySelector('[data-poll="' + pollId + '"]');
  if (!node) return;
  const votes = pollVotes(pollId);
  let total = 0;
  for (const set of votes.values()) total += set.size;
  const mine = new Set();
  for (const [choice, set] of votes) if (set.has(S.me.id)) mine.add(choice);
  node.querySelectorAll('.poll-opt').forEach((btn) => {
    const idx = Number(btn.dataset.choice);
    const set = votes.get(idx) || new Set();
    const pct = total ? Math.round((set.size / total) * 100) : 0;
    btn.classList.toggle('voted', mine.has(idx));
    const bar = btn.querySelector('.poll-bar');
    if (bar) bar.style.width = pct + '%';
    const count = btn.querySelector('.poll-count');
    if (count) count.textContent = set.size ? `${pct}% · ${set.size}` : '';
  });
  const foot = node.querySelector('.poll-total');
  if (foot) foot.textContent = total ? `${total} صوت` : 'لسه محدش صوّت';
}

function renderPoll(payload) {
  const wrap = el('div', 'poll');
  wrap.dataset.poll = payload.pollId;
  wrap.append(el('div', 'poll-q', payload.q || 'تصويت'));
  (payload.opts || []).forEach((opt, idx) => {
    const btn = el('button', 'poll-opt');
    btn.dataset.choice = String(idx);
    const bar = el('i', 'poll-bar');
    btn.append(bar);
    btn.append(el('span', 'poll-label', opt));
    btn.append(el('span', 'poll-count'));
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const votes = pollVotes(payload.pollId);
      const mine = [...votes.values()].some((set) => set.has(S.me.id));
      sendEncrypted(S.active, { t: 'vote', poll: payload.pollId, choice: idx, at: Date.now() })
        .catch((err) => toast(err.message, true));
      if (!mine) { /* the echo from the server repaints the result */ }
    });
    wrap.append(btn);
  });
  wrap.append(el('div', 'poll-total'));
  setTimeout(() => paintPoll(payload.pollId), 0);
  return wrap;
}

function createPoll() {
  openModal((body) => {
    body.append(el('h3', null, 'تصويت جديد'));
    const f = el('label', 'field');
    f.append(el('span', null, 'السؤال'));
    const q = el('input');
    q.placeholder = 'مثلاً: نخرج إمتى؟';
    f.append(q);
    const opts = [];
    const box = el('div', 'poll-inputs');
    for (let i = 0; i < 4; i += 1) {
      const inp = el('input');
      inp.placeholder = 'اختيار ' + (i + 1) + (i > 1 ? ' (اختياري)' : '');
      opts.push(inp);
      box.append(inp);
    }
    const go = el('button', 'btn primary full', 'ابعت التصويت');
    go.addEventListener('click', async () => {
      const question = q.value.trim();
      const list = opts.map((n) => n.value.trim()).filter(Boolean);
      if (!question) return toast('اكتب السؤال', true);
      if (list.length < 2) return toast('لازم اختيارين على الأقل', true);
      try {
        closeModal();
        await sendEncrypted(S.active, {
          t: 'poll',
          pollId: 'p_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
          q: question,
          opts: list,
          at: Date.now(),
        });
      } catch (e) { toast(e.message, true); }
    });
    const cancel = el('button', 'btn ghost full', 'إلغاء');
    cancel.addEventListener('click', closeModal);
    body.append(f, box, go, cancel);
  });
}

/* ---------- بحث ---------- */

$('#conv-filter').addEventListener('input', (e) => {
  S.filter = e.target.value;
  renderConvList();
  renderPeople();
});

function clearSearchMarks() {
  document.querySelectorAll('.bubble.hit').forEach((n) => n.classList.remove('hit'));
  $('#chat-search-count').textContent = '';
  S.searchHits = [];
  S.searchIndex = -1;
}

function scrollToMsg(id) {
  const node = document.querySelector(`[data-msg="${id}"]`);
  if (node) node.scrollIntoView({ block: 'center', behavior: 'smooth' });
}

function runChatSearch(raw) {
  clearSearchMarks();
  const term = String(raw || '').trim().toLowerCase();
  if (!term) return;
  const hits = [];
  for (const [id, payload] of S.payloads) {
    if (!payload || payload.t !== 'text') continue;
    if (String(payload.text || '').toLowerCase().includes(term)) hits.push(id);
  }
  S.searchHits = hits;
  for (const id of hits) {
    const bubble = document.querySelector(`[data-msg="${id}"] .bubble`);
    if (bubble) bubble.classList.add('hit');
  }
  $('#chat-search-count').textContent = hits.length ? `${hits.length} نتيجة` : 'مفيش نتيجة';
  if (hits.length) { S.searchIndex = 0; scrollToMsg(hits[0]); }
}

$('#btn-chat-search').addEventListener('click', () => {
  const bar = $('#chat-search');
  bar.hidden = !bar.hidden;
  if (bar.hidden) { clearSearchMarks(); $('#chat-search-input').value = ''; }
  else $('#chat-search-input').focus();
});
$('#chat-search-input').addEventListener('input', (e) => runChatSearch(e.target.value));
$('#chat-search-input').addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' || !S.searchHits.length) return;
  S.searchIndex = (S.searchIndex + 1) % S.searchHits.length;
  scrollToMsg(S.searchHits[S.searchIndex]);
});

/* ================= modals ================= */

function openModal(build) {
  const body = $('#modal-body');
  body.className = 'modal';
  body.innerHTML = '';
  build(body);
  $('#modal').hidden = false;
}
function closeModal() { $('#modal').hidden = true; }
$('#modal').addEventListener('click', (e) => { if (e.target.id === 'modal') closeModal(); });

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

/* ================= حسابي ================= */

const AVATAR_COLORS = ['#7c5cff', '#22d3ee', '#34d399', '#fbbf24', '#f87171', '#f472b6'];

function fmtBytes(n) {
  const b = Number(n || 0);
  if (b < 1024) return b + ' B';
  if (b < 1024 * 1024) return (b / 1024).toFixed(0) + ' KB';
  return (b / 1024 / 1024).toFixed(1) + ' MB';
}

function openProfile() {
  openModal((body) => {
    body.append(el('h3', null, 'حسابي'));
    const keyBtn = el('button', 'btn ghost full', '🔑 نسخة احتياطية للمفاتيح');
    keyBtn.addEventListener('click', openKeyBackup);
    body.append(keyBtn);
    body.append(el('p', 'sub', `${S.me.email} · ${S.me.role === 'owner' ? 'مالك التطبيق' : 'عضو'} · من ${new Date(S.me.createdAt).toLocaleDateString('ar-EG')}`));

    const nameField = el('label', 'field');
    nameField.append(el('span', null, 'الاسم الظاهر'));
    const nameInput = el('input');
    nameInput.value = S.me.displayName;
    nameInput.maxLength = 40;
    nameField.append(nameInput);

    const colorLabel = el('label', 'field');
    colorLabel.append(el('span', null, 'لون الأفاتار'));
    const colorRow = el('div');
    colorRow.style.display = 'flex';
    colorRow.style.gap = '8px';
    let picked = S.me.avatarColor || AVATAR_COLORS[0];
    for (const color of AVATAR_COLORS) {
      const swatch = el('button');
      swatch.type = 'button';
      swatch.style.cssText = `width:30px;height:30px;border-radius:9px;border:2px solid ${color === picked ? '#fff' : 'transparent'};background:${color}`;
      swatch.addEventListener('click', () => {
        picked = color;
        colorRow.querySelectorAll('button').forEach((x) => { x.style.borderColor = 'transparent'; });
        swatch.style.borderColor = '#fff';
      });
      colorRow.append(swatch);
    }
    colorLabel.append(colorRow);

    const save = el('button', 'btn primary full', 'حفظ البيانات');
    save.addEventListener('click', async () => {
      try {
        const { user } = await api('/api/me/profile', {
          method: 'POST',
          body: { displayName: nameInput.value.trim(), avatarColor: picked },
        });
        S.me = { ...S.me, ...user };
        paintMe();
        $('#btn-admin').hidden = S.me.role !== 'owner';
        if (S.me.role === 'owner') toast('بقيت مالك DARK');
        toast('اتحفظ');
        await refreshConvs();
      } catch (e) { toast(e.message, true); }
    });

    const notifRow = el('div', 'switch-row');
    notifRow.append(el('span', null, 'إشعارات المتصفح'));
    const notifBtn = el('button', 'mini-btn', ('Notification' in window && Notification.permission === 'granted') ? 'مفعّلة' : 'تشغيل');
    notifBtn.addEventListener('click', async () => {
      if (!('Notification' in window)) { toast('المتصفح ده مش بيدعم الإشعارات', true); return; }
      const perm = await Notification.requestPermission();
      notifBtn.textContent = perm === 'granted' ? 'مفعّلة' : 'مرفوضة';
    });
    notifRow.append(notifBtn);

    body.append(nameField, colorLabel, save, notifRow);

    if (!S.me.email) {
      body.append(el('h3', null, 'ضيف إيميلك'));
      const note = el('p', 'sub');
      note.textContent = 'الحساب ده اتعمل قبل ما الإيميل يبقى طريقة الدخول. حط إيميلك عشان تدخل بيه من أي جهاز.';
      const emailField = el('label', 'field');
      emailField.append(el('span', null, 'الإيميل'));
      const emailInput = el('input');
      emailInput.type = 'text';
      emailInput.dir = 'ltr';
      emailInput.placeholder = 'you@example.com';
      emailField.append(emailInput);
      const pwField = el('label', 'field');
      pwField.append(el('span', null, 'كلمة المرور'));
      const pwInput = el('input');
      pwInput.type = 'password';
      pwInput.dir = 'ltr';
      pwField.append(pwInput);
      const emailBtn = el('button', 'btn full', 'حفظ الإيميل');
      emailBtn.addEventListener('click', async () => {
        try {
          const res = await api('/api/me/email', {
            method: 'POST',
            body: { email: emailInput.value.trim(), password: pwInput.value },
          });
          S.me = { ...S.me, ...res.user };
          paintMe();
          toast('الإيميل اتسجل');
        } catch (e) { toast(e.message, true); }
      });
      body.append(note, emailField, pwField, emailBtn);
    }

    body.append(el('h3', null, 'تغيير كلمة المرور'));
    const curField = el('label', 'field');
    curField.append(el('span', null, 'كلمة المرور الحالية'));
    const curInput = el('input');
    curInput.type = 'password';
    curInput.dir = 'ltr';
    curField.append(curInput);
    const newField = el('label', 'field');
    newField.append(el('span', null, 'كلمة المرور الجديدة'));
    const newInput = el('input');
    newInput.type = 'password';
    newInput.dir = 'ltr';
    newField.append(newInput);
    const pwBtn = el('button', 'btn full', 'تغيير كلمة المرور');
    pwBtn.addEventListener('click', async () => {
      try {
        await api('/api/me/password', {
          method: 'POST',
          body: { currentPassword: curInput.value, newPassword: newInput.value },
        });
        curInput.value = '';
        newInput.value = '';
        toast('اتغيرت، وباقي الأجهزة اتقفلت');
      } catch (e) { toast(e.message, true); }
    });
    body.append(curField, newField, pwBtn);

    const foot = el('p', 'muted small');
    foot.textContent = 'المفاتيح الخاصة بيك على الجهاز ده بس. لو مسحت بيانات المتصفح، الرسائل القديمة مش هتتفتح تاني.';
    body.append(foot);
  });
}

$('#btn-profile').addEventListener('click', openProfile);

/* ================= لوحة المالك ================= */

const ACTION_LABELS = {
  ban: 'إيقاف حساب',
  unban: 'فك إيقاف حساب',
  'force-logout': 'قفل جلسات مستخدم',
  'delete-user': 'حذف حساب',
  settings: 'تغيير إعدادات',
};

$('#btn-admin').addEventListener('click', openAdminPanel);

function openAdminPanel() {
  openModal((body) => {
    body.classList.add('wide');
    body.append(el('h3', null, 'لوحة المالك'));
    body.append(el('p', 'sub', 'تحكم في الحسابات وإعدادات التطبيق. محتوى الرسائل نفسه مشفّر على أجهزة الأعضاء والسيرفر مش شايفه — فاللوحة دي مش بتفتح رسايل حد.'));
    const tabs = el('div', 'admin-tabs');
    const content = el('div');
    const views = [
      ['نظرة عامة', renderAdminOverview],
      ['المستخدمين', renderAdminUsers],
      ['الإعدادات', renderAdminSettings],
      ['السجل', renderAdminLog],
    ];
    for (const [label, render] of views) {
      const btn = el('button', 'tab', label);
      btn.addEventListener('click', () => {
        tabs.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t === btn));
        content.innerHTML = '';
        render(content);
      });
      tabs.append(btn);
    }
    body.append(tabs, content);
    tabs.querySelector('.tab').classList.add('active');
    renderAdminOverview(content);
  });
}

async function renderAdminOverview(box) {
  box.innerHTML = '<p class="muted small">بنجهّز الأرقام…</p>';
  let o;
  try { o = await api('/api/admin/overview'); } catch (e) { box.textContent = e.message; return; }
  box.innerHTML = '';
  const grid = el('div', 'stat-grid');
  const stat = (v, label) => {
    const d = el('div', 'stat');
    d.append(el('b', null, String(v)), el('span', null, label));
    return d;
  };
  grid.append(
    stat(o.users, 'مستخدم'),
    stat(o.online, 'متصل الآن'),
    stat(o.newToday, 'جديد ٢٤ ساعة'),
    stat(o.activeToday, 'نشط ٢٤ ساعة'),
    stat(o.banned, 'موقوف'),
    stat(o.messages, 'رسالة'),
    stat(o.conversations, 'محادثة'),
    stat(o.groups, 'مجموعة'),
    stat(o.files, 'ملف'),
    stat(fmtBytes(o.fileBytes), 'حجم الملفات'),
  );
  box.append(grid);
  const info = el('p', 'muted small');
  info.textContent = `التخزين: ${o.storage} · شغّال من ${Math.round(o.uptime / 60)} دقيقة · إيميل المالك: ${o.ownerEmail}`;
  box.append(info);
}

async function renderAdminUsers(box) {
  box.innerHTML = '';
  const bar = el('div', 'conv-search');
  bar.style.margin = '0 0 10px';
  bar.innerHTML = ICON('search', 'ico sm');
  const input = el('input');
  input.type = 'search';
  input.placeholder = 'دوّر بالإيميل أو الاسم…';
  bar.append(input);
  const listBox = el('div');
  box.append(bar, listBox);

  const load = async () => {
    listBox.innerHTML = '<p class="muted small">بنجيب الحسابات…</p>';
    let users = [];
    try {
      ({ users } = await api('/api/admin/users?q=' + encodeURIComponent(input.value.trim())));
    } catch (e) { listBox.textContent = e.message; return; }
    listBox.innerHTML = '';
    if (!users.length) { listBox.append(el('p', 'muted small', 'مفيش حسابات.')); return; }
    for (const u of users) listBox.append(adminUserRow(u, load));
  };

  let timer;
  input.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(load, 250); });
  await load();
}

function adminUserRow(u, reload) {
  const row = el('div', 'admin-row');
  const av = el('div', 'avatar' + (u.online ? ' online' : ''));
  av.textContent = (u.displayName || '?').slice(0, 1).toUpperCase();
  const info = el('div', 'grow');
  const nameLine = el('div');
  nameLine.append(el('strong', null, u.displayName));
  if (u.role === 'owner') nameLine.append(el('span', 'tag owner', 'مالك'));
  if (u.banned) nameLine.append(el('span', 'tag bad', 'موقوف'));
  if (u.online) nameLine.append(el('span', 'tag ok', 'متصل'));
  info.append(nameLine);
  const meta = el('div', 'muted small');
  meta.textContent = `${u.email} · ${u.messages} رسالة · ${u.conversations} محادثة · آخر ظهور ${fmtWhen(u.lastSeenAt)}`;
  info.append(meta);
  row.append(av, info);

  if (u.role !== 'owner') {
    const ban = el('button', 'mini-btn' + (u.banned ? '' : ' bad'), u.banned ? 'فك الإيقاف' : 'إيقاف');
    ban.addEventListener('click', async () => {
      try {
        await api(`/api/admin/users/${u.id}/ban`, { method: 'POST', body: { banned: !u.banned } });
        toast(u.banned ? 'اتفك الإيقاف' : 'اتوقف الحساب');
        reload();
      } catch (e) { toast(e.message, true); }
    });
    const out = el('button', 'mini-btn', 'خروج');
    out.addEventListener('click', async () => {
      try { await api(`/api/admin/users/${u.id}/logout`, { method: 'POST' }); toast('اتقفلت جلساته'); reload(); }
      catch (e) { toast(e.message, true); }
    });
    const del = el('button', 'mini-btn bad', 'حذف');
    del.addEventListener('click', async () => {
      if (!confirm(`حذف حساب ${u.displayName} نهائيًا؟`)) return;
      try { await api(`/api/admin/users/${u.id}`, { method: 'DELETE' }); toast('اتحذف الحساب'); reload(); }
      catch (e) { toast(e.message, true); }
    });
    row.append(ban, out, del);
  }
  return row;
}

async function renderAdminSettings(box) {
  box.innerHTML = '';
  let o;
  try { o = await api('/api/admin/overview'); } catch (e) { box.textContent = e.message; return; }
  const s = o.settings;

  const regRow = el('div', 'switch-row');
  regRow.append(el('span', null, 'التسجيل مفتوح لأي حد عنده اللينك'));
  const reg = el('input');
  reg.type = 'checkbox';
  reg.checked = s.registrationOpen;
  regRow.append(reg);

  const annField = el('label', 'field');
  annField.append(el('span', null, 'رسالة لكل المستخدمين (فوق الشات وعلى شاشة الدخول)'));
  const ann = el('textarea', 'settings-area');
  ann.value = s.announcement || '';
  ann.placeholder = 'مثال: التطبيق في مرحلة تجريبية مع الأصحاب.';
  annField.append(ann);

  const sizeRow = el('div', 'switch-row');
  sizeRow.append(el('span', null, 'أقصى حجم للملف (ميجا)'));
  const size = el('input', 'settings-input');
  size.type = 'number';
  size.min = '1';
  size.max = '25';
  size.value = s.maxFileMb;
  sizeRow.append(size);

  const save = el('button', 'btn primary full', 'حفظ الإعدادات');
  save.addEventListener('click', async () => {
    try {
      const res = await api('/api/admin/settings', {
        method: 'POST',
        body: { registrationOpen: reg.checked, announcement: ann.value, maxFileMb: Number(size.value) },
      });
      S.cfg = res.settings;
      showAnnouncement(res.settings.announcement);
      toast('اتحفظت الإعدادات');
    } catch (e) { toast(e.message, true); }
  });

  box.append(regRow, annField, sizeRow, save);
}

async function renderAdminLog(box) {
  box.innerHTML = '<p class="muted small">بنجيب السجل…</p>';
  let log = [];
  try { ({ log } = await api('/api/admin/log')); } catch (e) { box.textContent = e.message; return; }
  box.innerHTML = '';
  if (!log.length) { box.append(el('p', 'muted small', 'مفيش عمليات لسه.')); return; }
  for (const item of log) {
    const row = el('div', 'admin-row');
    const info = el('div', 'grow');
    info.append(el('div', null, ACTION_LABELS[item.action] || item.action));
    const meta = el('div', 'muted small');
    meta.textContent = new Date(item.createdAt).toLocaleString('ar-EG')
      + (item.detail && item.detail.email ? ' · ' + item.detail.email : '');
    info.append(meta);
    row.append(info);
    box.append(row);
  }
}

/* ================= start ================= */

(async () => {
  try {
    const cfg = await (await fetch('/api/config')).json();
    if (cfg && cfg.appName) S.cfg = cfg;
    if (cfg && cfg.announcement) {
      const box = $('#auth-notice');
      box.textContent = cfg.announcement;
      box.hidden = false;
    }
    if (cfg && cfg.registrationOpen === false) {
      const tab = document.querySelector('.tab[data-mode="register"]');
      if (tab) { tab.disabled = true; tab.style.opacity = 0.45; tab.title = 'التسجيل مقفول حاليًا'; }
    }
  } catch { /* the login form still works */ }
  if (!S.token) return;
  try { await boot(); } catch { localStorage.removeItem(TOKEN_KEY); }
})();

/* ---------- PWA ---------- */

if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => { /* http or old browser */ });
  });
}

// expose a little surface for the automated browser test
window.__dark = { state: S, sendTextMessage, openConv };
window.__sakinah = window.__dark;
