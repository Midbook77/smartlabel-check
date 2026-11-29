// SmartLabel Check service worker: keeps the app and the OCR files on the device so it works offline.
// Change VERSION whenever any file changes, so devices pick up the new copy.
const VERSION = 'slc-v3';
const FILES = [
  './', './index.html', './manifest.json',
  './icons/icon-192.png', './icons/icon-512.png', './icons/icon-maskable-512.png',
  './lib/tesseract.min.js', './lib/worker.min.js',
  './lib/core/tesseract-core-simd-lstm.wasm.js', './lib/core/tesseract-core-lstm.wasm.js',
  './lang/eng.traineddata.gz'
];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(VERSION).then(c => c.addAll(FILES)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== VERSION).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET') return;
  const url = new URL(e.request.url);
  if (url.origin !== location.origin) return; // fonts etc. go to the network as usual
  // The page itself: try the network first so rule updates arrive, fall back to the saved copy.
  if (e.request.mode === 'navigate') {
    e.respondWith(fetch(e.request).then(r => {
      const copy = r.clone(); caches.open(VERSION).then(c => c.put('./index.html', copy)); return r;
    }).catch(() => caches.match('./index.html')));
    return;
  }
  // Everything else (OCR engine, language data, icons): saved copy first.
  e.respondWith(caches.match(e.request, {ignoreSearch: true}).then(hit => hit || fetch(e.request)));
});
