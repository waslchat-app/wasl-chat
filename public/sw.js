/* DARK service worker — caches the app shell only. Messages never go through
   the cache: every /api/ request is left to the network so ciphertext is
   fetched live and nothing private is stored by the service worker. */
const CACHE = 'dark-shell-v4';
const SHELL = [
  '/',
  '/index.html',
  '/styles.css',
  '/app.js',
  '/crypto.js',
  '/manifest.json',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/')) return; // never cached, never intercepted

  // Network first: a new deploy must reach the phone on the next open, not
  // whenever the cache happens to expire. The cache is the offline fallback.
  event.respondWith(
    fetch(req).then((res) => {
      if (res && res.ok && (url.pathname === '/' || /\.(css|js|json|png|svg|ico|woff2?)$/.test(url.pathname))) {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(req, copy)).catch(() => {});
      }
      return res;
    }).catch(() => caches.match(req).then((hit) => hit || caches.match('/index.html'))),
  );
});
