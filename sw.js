// SmartLabel Check service worker.
// The app is online: pages, settings and rules always come from the network.
// Only the large OCR files are kept on the device so they are not downloaded every time.
const VERSION = 'slc-v17';
const HEAVY = ['./lib/tesseract.min.js', './lib/worker.min.js',
  './lib/core/tesseract-core-simd-lstm.wasm.js', './lib/core/tesseract-core-lstm.wasm.js',
  './lang/eng.traineddata.gz', './lib/supabase.js', './lib/zxing/reader.js', './lib/zxing/zxing_reader.wasm'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(VERSION).then(c => c.addAll(HEAVY)).catch(() => {}).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== VERSION).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET') return;
  const url = new URL(e.request.url);
  if (url.origin !== location.origin) return;
  const heavy = url.pathname.includes('/lib/') || url.pathname.includes('/lang/');
  // Pages, settings and rules are left to the browser (no respondWith): Safari refuses to
  // re-fetch a page request with extra options, which left a white screen.
  if (!heavy) return;
  e.respondWith(caches.match(e.request, {ignoreSearch: true}).then(hit => hit || fetch(e.request).then(r => {
    if (r && r.ok) { const copy = r.clone(); caches.open(VERSION).then(c => c.put(e.request, copy)).catch(() => {}); }
    return r;
  })).catch(() => fetch(e.request)));
});
