/* Mortgage Lending Assistant — service worker (offline shell + installability).
   Network-first for page navigations (so deploys are picked up), cache-first
   for our own static icons. Supabase/CDN requests pass straight through. */
const CACHE = "mla-v3";
const ASSETS = ["/", "/index.html", "/icon-192.png", "/icon-512.png", "/manifest.json"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", e => {
  const req = e.request;
  if (req.method !== "GET") return;                 // never touch RPC/auth POSTs
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;  // let CDN / Supabase go to network
  if (req.mode === "navigate") {                     // fresh app on each load, offline fallback
    e.respondWith(fetch(req).catch(() => caches.match("/index.html")));
    return;
  }
  e.respondWith(caches.match(req).then(r => r || fetch(req)));
});
