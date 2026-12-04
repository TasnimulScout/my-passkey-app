// Minimal service worker: kono cache nai, tai login/session kokhono stale hobe na.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", () => {});
