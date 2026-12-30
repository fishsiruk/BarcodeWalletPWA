// Barcode Wallet PWA service worker — stable loader.
//
// This file deliberately carries NO version or build
// stamp and is not expected to change between releases.
// That is the core of the signed-update design:
//
// - A page cannot authenticate a *waiting* service
//   worker: a hostile host could serve different sw.js
//   bytes to the browser's update check than to a page
//   fetch, and a fake worker could mimic any handshake.
//   So signed updates never install a new worker.
// - Instead the page verifies the admin-signed manifest
//   and every file in it, stages the verified bytes in
//   a new cache, and asks THIS worker (the trusted one
//   already running) to adopt it. This worker re-hashes
//   every staged file against the signed manifest list
//   the page passes before flipping the adopted-cache
//   pointer in the "bw-state" cache. After adoption the
//   app shell is served only from that verified cache —
//   never from the network — so host bytes cannot slip
//   in through a later fetch.
// - If a signed release changes sw.js itself, the page
//   refuses the in-app update (reinstall ceremony; see
//   README). The page also never activates a waiting
//   worker; SKIP_WAITING below exists only so the v0.1
//   page can hand over to this worker during the v0.2
//   bootstrap. v0.2+ pages never send it.
//
// First install is trust-on-first-use: this worker caches
// the shell it was downloaded with ("bw-tofu-shell").
// There is no pinned key yet at that point; the user pins
// the admin key in the app, and every later update is
// verified against it. Relay traffic (cross-origin) and
// cache-busted update fetches (?bwcb=…) are network-only.
const STATE_CACHE = "bw-state";
const STATE_KEY = "bw-adopted.json";
const TOFU_CACHE = "bw-tofu-shell";
const SHELL = [
  "index.html", "style.css", "app.js", "core.js",
  "barcodes.js", "manifest.webmanifest", "icon.svg",
  "icon-180.png", "icon-192.png", "icon-512.png",
  "version.json", "sw.js",
];

let adoptedMemo = null; // {cache, version, versionName,
// manifestSha256, files:[paths], tofu} | null

async function readAdopted() {
  if (adoptedMemo) return adoptedMemo;
  try {
    const cache = await caches.open(STATE_CACHE);
    const hit = await cache.match(STATE_KEY);
    if (hit) adoptedMemo = await hit.json();
  } catch (e) { /* fall through */ }
  return adoptedMemo;
}
async function writeAdopted(state) {
  const cache = await caches.open(STATE_CACHE);
  await cache.put(STATE_KEY, new Response(JSON.stringify(state), {
    headers: { "Content-Type": "application/json" },
  }));
  adoptedMemo = state;
}

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const existing = await readAdopted();
    if (!existing) {
      // First install (or v0.2 bootstrap): TOFU shell.
      const cache = await caches.open(TOFU_CACHE);
      try {
        await cache.addAll(SHELL);
      } catch (e) {
        // Offline/flaky install: cache what we can; the
        // fetch handler falls back to network for paths
        // outside the adopted list.
        await Promise.allSettled(SHELL.map((p) => cache.add(p)));
      }
      await writeAdopted({ cache: TOFU_CACHE, version: 0,
        versionName: "", manifestSha256: "", files: SHELL,
        tofu: true });
    }
    // Deliberately no self.skipWaiting(): on bootstrap the
    // old page asks; on first install there is no old
    // worker, so this activates on its own.
  })());
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    // Remove pre-v0.2 caches ("barcode-wallet-0.1-…").
    // Keep every bw-* cache: adopted shell, state, and
    // any staged verified update.
    const keys = await caches.keys();
    await Promise.all(keys
      .filter((k) => !k.startsWith("bw-"))
      .map((k) => caches.delete(k)));
    await self.clients.claim();
  })());
});

async function sha256Hex(bytes) {
  const h = new Uint8Array(
    await crypto.subtle.digest("SHA-256", bytes));
  return [...h].map((x) => x.toString(16).padStart(2, "0")).join("");
}

// Adopt a staged, page-verified cache. Re-hash every
// staged file here as well: the pointer only flips if
// the bytes in Cache Storage still match the signed
// manifest list exactly.
async function adopt(msg) {
  const staged = await caches.open(msg.cacheName);
  const scope = self.registration.scope;
  for (const entry of msg.files) {
    const hit = await staged.match(new URL(entry.path, scope).href);
    if (!hit) return { ok: false, reason: "staged file missing: " + entry.path };
    const bytes = await hit.arrayBuffer();
    if (bytes.byteLength !== entry.size) {
      return { ok: false, reason: "staged size mismatch: " + entry.path };
    }
    if (await sha256Hex(bytes) !== entry.sha256) {
      return { ok: false, reason: "staged hash mismatch: " + entry.path };
    }
  }
  const prev = await readAdopted();
  await writeAdopted({ cache: msg.cacheName,
    version: msg.version, versionName: msg.versionName,
    manifestSha256: msg.manifestSha256,
    files: msg.files.map((f) => f.path), tofu: false });
  // Drop the previous shell cache (TOFU or older verified).
  if (prev && prev.cache && prev.cache !== msg.cacheName) {
    await caches.delete(prev.cache);
  }
  return { ok: true };
}

self.addEventListener("message", (event) => {
  const data = event.data || {};
  if (data.type === "SKIP_WAITING") {
    // Bootstrap only (v0.1 page → this worker). The
    // v0.2+ page never sends this; a waiting worker
    // after bootstrap is treated as hostile/unknown
    // and is never activated by the app.
    self.skipWaiting();
    return;
  }
  const port = event.ports && event.ports[0];
  if (!port) return;
  if (data.type === "BW_STATE") {
    event.waitUntil(readAdopted().then(
      (s) => port.postMessage({ ok: true, state: s }),
      (e) => port.postMessage({ ok: false, reason: String(e) })));
  } else if (data.type === "BW_ADOPT") {
    event.waitUntil(adopt(data).then(
      (r) => port.postMessage(r),
      (e) => port.postMessage(
        { ok: false, reason: "adopt failed: " + e.message })));
  }
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET") return;
  if (url.origin !== self.location.origin) return; // relay
  // Update checks are cache-busted by the page and must
  // reach the network untouched.
  if (url.searchParams.has("bwcb")) return;
  const scopePath = new URL(self.registration.scope).pathname;
  let rel = url.pathname.startsWith(scopePath)
    ? url.pathname.substring(scopePath.length) : null;
  if (rel === "") rel = "index.html";
  event.respondWith((async () => {
    const adopted = await readAdopted();
    if (adopted && rel && adopted.files.includes(rel)) {
      // App shell: verified cache only, never network.
      const cache = await caches.open(adopted.cache);
      const hit = await cache.match(
        new URL(rel, self.registration.scope).href);
      if (hit) return hit;
      return new Response("app file missing from verified cache",
        { status: 504, statusText: "verified cache miss" });
    }
    if (event.request.mode === "navigate") {
      // Unknown navigation path: serve the shell so the
      // SPA can route; fall back to network pre-adoption.
      if (adopted) {
        const cache = await caches.open(adopted.cache);
        const hit = await cache.match(
          new URL("index.html", self.registration.scope).href);
        if (hit) return hit;
      }
      return fetch(event.request);
    }
    // Same-origin but not part of the signed shell
    // (e.g. favicon): network, never cached.
    return fetch(event.request);
  })());
});
