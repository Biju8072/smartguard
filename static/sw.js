const CACHE_NAME = 'smartguard-shell-v2';
const SHELL_ASSETS = [
  '/static/css/leaflet.css',
  '/static/js/leaflet.js',
  '/static/js/lucide.min.js',
  '/static/favicon.svg',
  '/static/pwa-icon-192.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // Never cache authenticated API, media, or admin endpoints
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/media/') || url.pathname.startsWith('/admin/')) {
    return;
  }
  if (url.pathname.startsWith('/static/')) {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res && res.ok) {
            const copy = res.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(req, copy)).catch(() => {});
          }
          return res;
        })
        .catch(() => caches.match(req))
    );
  }
});

self.addEventListener('push', (event) => {
  let payload = {};
  if (event.data) {
    try {
      payload = event.data.json();
    } catch (e) {
      payload = { body: event.data.text() };
    }
  }

  const sosId = payload.sos_id || null;
  const title = payload.title || 'EMERGENCY: Campus SOS';
  const targetUrl = payload.url || (sosId ? `/?sos=${sosId}` : '/');
  const tag = payload.tag || (sosId ? `smartguard-sos-${sosId}` : 'smartguard-sos');

  const options = {
    body: payload.body || 'Emergency alert reported on campus. Open SmartGuard to respond.',
    icon: '/static/pwa-icon-192.png',
    badge: '/static/pwa-icon-192.png',
    requireInteraction: true,
    vibrate: [300, 150, 300, 150, 500, 150, 300],
    renotify: true,
    tag,
    data: {
      url: targetUrl,
      sos_id: sosId,
    },
  };

  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const data = (event.notification && event.notification.data) || {};
  const sosId = data.sos_id || null;
  const targetUrl = data.url || (sosId ? `/?sos=${sosId}` : '/');

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(async (clientList) => {
      for (const client of clientList) {
        try {
          if (new URL(client.url).origin === self.location.origin) {
            if ('focus' in client) {
              await client.focus();
            }
            client.postMessage({
              type: 'OPEN_SOS_ALERT',
              sos_id: sosId,
              url: targetUrl,
            });
            return;
          }
        } catch (err) { }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    })
  );
});
