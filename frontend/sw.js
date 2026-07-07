/* ── Service Worker ──
   Cache app shell for offline use only.
   API requests always go to network (never cached).
*/

const CACHE_NAME = 'notes-cache-v3';
const APP_SHELL = [
    '/',
    '/index.html',
    '/styles.css?v=13',
    '/crypto.js?v=13',
    '/notes.js?v=13',
    '/app.js?v=13',
    '/api.js?v=13',
    '/manifest.json',
    '/icons/icon-192.png',
    '/icons/icon-512.png'
];

// Install: cache app shell
self.addEventListener('install', (event) => {
    event.waitUntil(
        caches.open(CACHE_NAME).then((cache) => {
            return cache.addAll(APP_SHELL);
        })
    );
    self.skipWaiting();
});

// Activate: clean old caches and take control
self.addEventListener('activate', (event) => {
    event.waitUntil(
        caches.keys().then((keys) => {
            return Promise.all(
                keys.filter((key) => key !== CACHE_NAME)
                    .map((key) => caches.delete(key))
            );
        }).then(() => self.clients.claim())
    );
});

// Fetch: app shell from cache, API always from network
self.addEventListener('fetch', (event) => {
    const url = new URL(event.request.url);

    // API requests: always network, never cache
    if (url.pathname.startsWith('/api/')) {
        return;
    }

    // App shell: cache-first (strip ?v= for matching)
    const stripVersion = (p) => p.replace(/[?&]v=\d+/, '');
    const cleanPath = stripVersion(url.pathname + url.search);
    if (APP_SHELL.includes(cleanPath) || APP_SHELL.includes(url.pathname)) {
        event.respondWith(cacheFirst(event.request));
        return;
    }

    // Everything else: network-first
    event.respondWith(networkFirst(event.request));
});

async function cacheFirst(request) {
    const cached = await caches.match(request);
    return cached || fetch(request);
}

async function networkFirst(request) {
    try {
        return await fetch(request);
    } catch (e) {
        const cached = await caches.match(request);
        if (cached) return cached;
        throw e;
    }
}
