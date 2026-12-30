// Barcode Wallet PWA member app v0.10 (testing).
// v0.10: Android v0.44-v0.46 parity — Tag glass
// pane (Expand/Collapse all icon-only, long-press
// tooltip), Expiring above Tag pane, section gaps,
// solid-line hollow star, pinch zoom 50%-300% with
// pan + double-tap reset on generated + original.
// UI-only, no protocol/data change.
// v0.8: state language (active full-colour filled,
// inactive hollow), marker picker all-at-once in
// detail (lists keep cycle), Check balance after
// Current amount. UI-only.
// v0.7: detail layout parity — barcode/original
// immediately, PIN code then Show original, Spend +
// Current amount, equal Re-marker / Lock / Pin
// squares, bin/restore below. No Re-tag or Edit
// exists in this member PWA, so neither is invented.
// UI-only, no protocol/data change.
// v0.6: layout parity with Android v0.40 — one
// full-width Expiring soon bar, then tag groups,
// then To verify / All codes / Untagged / Recycle
// bin full-width bars below the groups (no Add bar,
// this is a member app). UI-only.
// v0.5: detail Protect bar parity (Android v0.39) and the
// detail Protect bar moved up below Show barcode /
// Original image (amount pane above it), before the
// spend actions. No Re-tag / Re-marker / Edit bars
// exist in the PWA, so none were invented.
// v0.4: UX parity — 4-second undo bar (Back dismisses
// it immediately), stronger Used-row dimming.
// v0.3: crypto-agility algorithm IDs + suite
// negotiation (core.js registry).
// Member only: join, view, use, spend, used/bin,
// protected-code PIN. No admin functions, no add-code
// import. Updates are admin-signed: the admin public key
// is pinned in the encrypted vault before joining, and
// only releases signed by that key can install (see
// README "Signed updates"). See README for scope.
import * as C from "./core.js";
import { renderBarcode, qrMatrix } from "./barcodes.js";

const APP_VERSION = "0.10";
const APP_VERSION_INT = 10;
const BUILD_HASH = "7485346994f2"; // stamped at release build
const $app = document.getElementById("app");
const $modal = document.getElementById("modal-root");

// ---------- tiny DOM helpers ----------
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}
function btn(label, cls, onclick) {
  const b = el("button", "btn " + (cls || ""), label);
  b.onclick = onclick;
  return b;
}
function toast(msg, ms) {
  const t = el("div", "toast", msg);
  document.body.appendChild(t);
  setTimeout(() => t.remove(), ms || 3200);
}

// ---------- undo bar (v0.4) ----------
// One bar at a time, exactly C.UNDO_MS (4000ms)
// everywhere: marked used / revived / recycle bin /
// restored. A new action replaces the old bar.
// Browser Back dismisses it immediately (popstate
// handler below); so does navigating to another view
// or locking. Undo restores the pre-action item state
// and logs the inverse action, so sync sees it too.
let undoBar = null; // {el, timer}
function dismissUndo() {
  if (!undoBar) return;
  clearTimeout(undoBar.timer);
  undoBar.el.remove();
  undoBar = null;
  document.body.classList.remove("has-undo");
}
function showUndo(msg, onUndo) {
  dismissUndo();
  const bar = el("div", "undobar");
  bar.setAttribute("role", "status");
  bar.appendChild(el("span", "undomsg", msg));
  const b = el("button", "undobtn", "Undo");
  b.onclick = () => { dismissUndo(); onUndo(); };
  bar.appendChild(b);
  document.body.appendChild(bar);
  document.body.classList.add("has-undo");
  undoBar = { el: bar, timer: setTimeout(dismissUndo, C.UNDO_MS) };
}
function itemStateSnap(it) {
  return { used: it.used, usedAt: it.usedAt,
    needsVerify: it.needsVerify, verifiedAt: it.verifiedAt,
    deleted: it.deleted, deletedAt: it.deletedAt };
}
function undoToState(it, snap, logName) {
  Object.assign(it, snap);
  it.updatedAt = Date.now();
  logAction(logName, it);
  markDirty();
  render();
}

// ---------- modal stack + browser Back ----------
// Dialogs and the PIN pad register a close function.
// Back precedence (C.backAction): dialog/pad first —
// Back closes it, the undo bar still goes away, and
// that press does not navigate. With no dialog open,
// Back dismisses the undo bar immediately AND the
// navigation proceeds in the same press.
const modalStack = [];
function registerModal(close) {
  const entry = { close };
  modalStack.push(entry);
  return () => {
    const i = modalStack.indexOf(entry);
    if (i >= 0) modalStack.splice(i, 1);
  };
}
let historyReady = false;
let applyingHistory = false;
let lastHistoryKey = "";
function viewKey(v) { return JSON.stringify(v); }
function syncHistory() {
  const key = viewKey(view);
  if (!historyReady) {
    history.replaceState({ bwView: view }, "");
    historyReady = true;
    lastHistoryKey = key;
    return;
  }
  if (key !== lastHistoryKey) {
    // Navigating away (topbar, row tap, lock…) also
    // dismisses a stale undo bar. Actions that show a
    // bar call showUndo() after render(), so the fresh
    // bar is never dismissed by its own navigation.
    if (!applyingHistory) dismissUndo();
    if (!applyingHistory) history.pushState({ bwView: view }, "");
    lastHistoryKey = key;
  }
}
window.addEventListener("popstate", (e) => {
  const action = C.backAction({
    modalOpen: modalStack.length > 0,
    undoOpen: !!undoBar,
  });
  if (action.dismissUndo) dismissUndo();
  if (action.closeModal) {
    const top = modalStack[modalStack.length - 1];
    if (top) top.close();
    // That Back press is spent on the dialog: restore
    // the current view's history entry so the next
    // Back navigates normally.
    history.pushState({ bwView: view }, "");
    lastHistoryKey = viewKey(view);
    return;
  }
  const target = e.state && e.state.bwView;
  applyingHistory = true;
  if (target && target.name) view = target;
  else view = { name: state ? "home" : "cover" };
  // Never navigate Back into setup screens once past
  // them (cover / pin / join); land on Home instead.
  if (state && view.name === "cover") view = { name: "home" };
  if (state && state.pinnedKey && view.name === "pin") {
    view = { name: C.inGroup(state.sync) ? "home" : "join" };
  }
  if (state && C.inGroup(state.sync) && view.name === "join") {
    view = { name: "home" };
  }
  lastHistoryKey = viewKey(view);
  render();
  applyingHistory = false;
});
function fmtDate(ms) {
  if (!ms) return "Old code";
  return new Date(ms).toLocaleDateString("en-GB",
    { day: "numeric", month: "short", year: "numeric" });
}
function colourCss(argb) {
  const n = argb >>> 0;
  return "#" + (n & 0xffffff).toString(16).padStart(6, "0");
}
function tagTile(tag, small) {
  const t = el("div", "tile" + (small ? " small" : ""));
  if (tag && tag.logoB64) {
    const img = el("img");
    img.src = "data:image/png;base64," + tag.logoB64;
    img.alt = "";
    t.appendChild(img);
    return t;
  }
  const c1 = colourCss(tag ? tag.colour : 0xFF546E7A);
  if (tag && tag.colour2) {
    const c2 = colourCss(tag.colour2);
    const split = tag.colourSplit || "diagonal";
    t.style.background = split === "vertical"
      ? `linear-gradient(90deg, ${c1} 50%, ${c2} 50%)`
      : split === "horizontal"
      ? `linear-gradient(180deg, ${c1} 50%, ${c2} 50%)`
      : `linear-gradient(135deg, ${c1} 50%, ${c2} 50%)`;
  } else t.style.background = c1;
  t.textContent = tag
    ? (tag.monogram || tag.emoji || tag.name.slice(0, 2).toUpperCase())
    : "?";
  return t;
}

// ---------- IndexedDB ----------
function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("barcode-wallet", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("kv");
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function kvGet(key) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const r = db.transaction("kv").objectStore("kv").get(key);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function kvSet(key, value) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction("kv", "readwrite");
    tx.objectStore("kv").put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}
async function kvDel(key) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction("kv", "readwrite");
    tx.objectStore("kv").delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

// ---------- encrypted vault ----------
// Passphrase -> PBKDF2-HMAC-SHA256 310k -> AES-256-GCM
// over the whole state JSON. IndexedDB "meta" holds
// {salt, crypto:{suite,kdf,aead,hash}} beside the sealed
// "vault" blob (algorithm IDs readable pre-decrypt);
// legacy meta without crypto means suite 1 and is
// upgraded on unlock. (WebAuthn PRF / Face ID unlock is
// a documented next step — passphrase only, auto-lock.)
let vaultKeyRaw = null;
let state = null; // {sync, data, pinAttempts, settings}
let view = { name: "cover" };
let unlockedItemId = ""; // protected-code session
let expandedGroups = new Set();
let lastActivity = Date.now();
let syncing = false;
// Signed-update / pinning session state (never persisted
// except updateStatus in settings).
let pinCandidate = null; // {raw, code, words, hash}
let pendingUpdate = null; // verified + staged, awaiting Install tap
let updateRefusal = "";
let updateChecking = false;
let adoptRequested = false;
let swWarning = false; // host offered a different service worker

function serializeState() {
  const d = state.data;
  return JSON.stringify({
    v: 1,
    crypto: C.vaultCrypto(),
    sync: state.sync,
    data: {
      items: d.items.map(C.itemToJson),
      tags: d.tags.map(C.tagToJson),
      categories: d.categories.map(C.categoryToJson),
      pendingIcons: d.pendingIcons,
      pendingIconRefs: d.pendingIconRefs,
      log: d.log.map(C.logToJson),
      tombstones: d.tombstones,
      binRetentionDays: d.binRetentionDays,
      pinVerifier: d.pinVerifier ? C.verifierToJson(d.pinVerifier) : null,
      autoLock: d.autoLock ? C.autoLockToJson(d.autoLock) : null,
    },
    pinAttempts: state.pinAttempts,
    settings: state.settings,
    // Pinned admin update-signing key. Vault-only: never
    // synced, so no group member can change it remotely.
    pinnedKey: state.pinnedKey,
  });
}
function deserializeState(json) {
  const o = JSON.parse(json);
  // Inner crypto block must name suite-1 algorithms;
  // an unknown ID is an "update the app" error, not a
  // wrong-passphrase or silent-reset fallback.
  C.validateVaultCrypto(o.crypto);
  const d = C.newData();
  d.items = (o.data.items || []).map(C.normalizeItem);
  d.tags = (o.data.tags || []).map(C.normalizeTag);
  d.categories = (o.data.categories || []).map(C.normalizeCategory);
  d.pendingIcons = o.data.pendingIcons || {};
  d.pendingIconRefs = o.data.pendingIconRefs || {};
  d.log = (o.data.log || []).map(C.normalizeLog);
  d.tombstones = o.data.tombstones || [];
  d.binRetentionDays = o.data.binRetentionDays == null ? 90 : o.data.binRetentionDays;
  d.pinVerifier = C.verifierFromJson(o.data.pinVerifier);
  d.autoLock = C.autoLockFromJson(o.data.autoLock);
  const sync = Object.assign(C.newSyncState(), o.sync || {});
  sync.cryptoSuite = C.requireSuite(sync.cryptoSuite, "wallet vault");
  d.adminDeviceId = sync.adminDeviceId;
  d.adminSeq = sync.adminSeq;
  // v0.1 vaults have no pinnedKey: null → pin prompt on
  // unlock, before sync/update. A corrupt code also
  // falls back to re-pinning rather than trusting it.
  let pinnedKey = null;
  if (o.pinnedKey && o.pinnedKey.code) {
    try {
      pinnedKey = C.validatePinnedKeyRecord(o.pinnedKey);
    } catch (e) {
      if (e.unsupportedAlgorithm) throw e;
      pinnedKey = null; // corrupt code: re-pin, never trust it
    }
  }
  return { sync, data: d,
    pinAttempts: o.pinAttempts || { failures: 0, lockedUntil: 0 },
    settings: Object.assign({ autoLockMinutes: 5, updateStatus: "" },
      o.settings || {}),
    pinnedKey };
}
let saveTimer = null;
function save() {
  if (!vaultKeyRaw || !state) return;
  clearTimeout(saveTimer);
  saveTimer = setTimeout(saveNow, 250);
}
async function saveNow() {
  if (!vaultKeyRaw || !state) return;
  const sealed = await C.seal(vaultKeyRaw,
    new TextEncoder().encode(serializeState()), C.VAULT_AAD);
  await kvSet("vault", C.b64url(sealed));
}
function freshState() {
  const d = C.newData();
  const cats = [["cat-supermarket","Supermarket"],["cat-cafe","Café"],
    ["cat-shops","Shops"],["cat-restaurant","Restaurant"],
    ["cat-ticket","Ticket"],["cat-travel","Travel"],["cat-fuel","Fuel"],
    ["cat-utility","Utility"],["cat-services","Services"],
    ["cat-other","Other"]];
  d.categories = cats.map(([id, name], i) =>
    ({ id, name, sortOrder: i, colour: 0,
       createdAt: Date.now(), updatedAt: Date.now() }));
  return { sync: C.newSyncState(), data: d,
    pinAttempts: { failures: 0, lockedUntil: 0 },
    settings: { autoLockMinutes: 5, updateStatus: "" },
    pinnedKey: null };
}
function pinnedRaw() {
  if (!state || !state.pinnedKey) return null;
  try { return C.parseBwpub(state.pinnedKey.code); }
  catch (e) { return null; }
}
function lock() {
  dismissUndo();
  vaultKeyRaw = null;
  state = null;
  unlockedItemId = "";
  pinCandidate = null;
  pendingUpdate = null;
  updateRefusal = "";
  view = { name: "cover" };
  render();
}
document.addEventListener("visibilitychange", () => {
  if (document.hidden && state) { saveNow(); lock(); }
});
for (const ev of ["pointerdown", "keydown"]) {
  document.addEventListener(ev, () => { lastActivity = Date.now(); }, true);
}
setInterval(() => {
  if (state && state.settings.autoLockMinutes > 0 &&
      Date.now() - lastActivity >
        state.settings.autoLockMinutes * 60000 &&
      view.name !== "barcode") {
    lock();
  }
}, 15000);

// ---------- PIN pad ----------
function pinPad(title, subtitle) {
  return new Promise((resolve) => {
    const verifier = state.data.pinVerifier;
    const back = el("div", "modal-back");
    const modal = el("div", "modal");
    modal.appendChild(el("h2", null, title));
    if (subtitle) modal.appendChild(el("p", "muted", subtitle));
    const dots = el("div", "pin-dots", "");
    const msg = el("p", "err", "");
    msg.style.textAlign = "center";
    modal.appendChild(dots);
    modal.appendChild(msg);
    const pad = el("div", "pinpad");
    let entered = "";
    let busy = false;
    const keys = [];
    const refresh = () => {
      dots.textContent = "●".repeat(entered.length) +
        "○".repeat(Math.max(0, (verifier ? verifier.len : 4) - entered.length));
      const remain = Math.max(0, state.pinAttempts.lockedUntil - Date.now());
      for (const k of keys) k.disabled = busy || remain > 0;
      msg.textContent = remain > 0
        ? "Too many wrong PINs — wait " + Math.ceil(remain / 1000) + "s"
        : msg.dataset.keep || "";
    };
    const timer = setInterval(refresh, 500);
    let unregister = () => {};
    const close = (result) => {
      unregister();
      clearInterval(timer);
      back.remove();
      resolve(result);
    };
    // Browser Back closes the pad (cancel), ahead of
    // any navigation; see C.backAction.
    unregister = registerModal(() => close(false));
    const submit = async () => {
      busy = true; refresh();
      let ok;
      try {
        ok = await C.verifyPin(verifier, entered);
      } catch (e) {
        busy = false;
        entered = "";
        msg.dataset.keep = e.message;
        refresh();
        return;
      }
      busy = false;
      if (ok) {
        state.pinAttempts = { failures: 0, lockedUntil: 0 };
        save();
        close(true);
      } else {
        state.pinAttempts.failures++;
        const delay = C.pinDelayAfterFailures(state.pinAttempts.failures);
        state.pinAttempts.lockedUntil = delay ? Date.now() + delay : 0;
        save();
        entered = "";
        msg.dataset.keep = "Wrong PIN";
        modal.classList.remove("shake");
        void modal.offsetWidth;
        modal.classList.add("shake");
        refresh();
      }
    };
    for (const label of ["1","2","3","4","5","6","7","8","9","Cancel","0","⌫"]) {
      const b = el("button", null, label);
      if (label === "Cancel" || label === "⌫") b.style.fontSize = "1.05rem";
      b.onclick = () => {
        msg.dataset.keep = "";
        if (label === "Cancel") close(false);
        else if (label === "⌫") { entered = entered.slice(0, -1); refresh(); }
        else if (verifier && entered.length < verifier.len) {
          entered += label;
          refresh();
          if (entered.length === verifier.len) submit();
        }
      };
      keys.push(b);
      pad.appendChild(b);
    }
    modal.appendChild(pad);
    back.appendChild(modal);
    $modal.appendChild(back);
    refresh();
  });
}
async function gateItem(it) {
  if (!it.protectedCode || unlockedItemId === it.id) return true;
  if (!state.data.pinVerifier) {
    toast("Protected code — ask the group admin to set the wallet PIN");
    return false;
  }
  const ok = await pinPad("🔒 " + C.itemTitle(it),
    "Enter the wallet PIN");
  if (ok) unlockedItemId = it.id;
  return ok;
}

// ---------- sync ----------
async function syncNow(manual) {
  if (syncing || !state || !C.inGroup(state.sync)) return;
  if (!state.pinnedKey) {
    // v0.1 vault not yet pinned: no sync until the admin
    // key is pinned (banner on Home explains).
    if (manual) toast("Pin the admin key before syncing");
    return;
  }
  syncing = true;
  render();
  const s = state.sync;
  try {
    // Cross-check other relay at most daily, or manual.
    if (s.backupRelayUrl &&
        (manual || Date.now() - s.lastCrossCheckAt > 24 * 3600 * 1000)) {
      const other = C.otherRelayUrl(s);
      if (other) {
        const r = await C.crossCheck(s, new C.HttpRelay(other));
        s.lastCrossCheckAt = Date.now();
        if (r.unsupportedAlgorithm) toast(r.unsupportedAlgorithm, 6000);
        if (r.relayChanged) toast("Relay changed by admin");
      }
    }
    let relay = new C.HttpRelay(C.activeRelayUrl(s));
    let res;
    try {
      res = await C.syncOnce(s, state.data, relay, {
        onSnapshotMerged: async () => { await saveNow(); render(); },
        onImageDownloaded: async () => { await saveNow(); },
        confirmLargeTransfer: async (bytes, count) =>
          confirm("Download " + count + " original images (" +
            Math.round(bytes / 1048576) + " MB) now?"),
      });
    } catch (e) {
      // Failover counting: only while backup answers.
      if (s.backupRelayUrl && s.activeRelay === "primary") {
        const probe = await C.probeRelay(s.backupRelayUrl);
        if (C.recordRelayFailure(s, Date.now(), probe === "ok")) {
          if (C.performMemberFailover(s)) {
            toast("Primary relay unreachable — switched to backup relay");
            relay = new C.HttpRelay(C.activeRelayUrl(s));
            res = await C.syncOnce(s, state.data, relay, {});
          } else throw e;
        } else throw e;
      } else throw e;
    }
    if (res.relayChanged) {
      toast("Relay changed — syncing again via new relay");
      await saveNow();
      syncing = false;
      return syncNow(false);
    }
    if (res.adminNote) toast(res.adminNote);
    if (res.unsupportedAlgorithm) toast(res.unsupportedAlgorithm, 6000);
    else if (res.status) toast(res.status);
    C.applyAutoLock(state.data.items, state.data.autoLock, Date.now());
  } catch (e) {
    toast("Sync failed: " + e.message, 5000);
    s.lastStatus = "Sync failed: " + e.message;
  } finally {
    syncing = false;
    await saveNow();
    render();
  }
}
function markDirty() {
  state.sync.dirty = true;
  save();
}
function logAction(action, it, detail) {
  state.data.log.push({ id: C.uuid(), ts: Date.now(), action,
    itemId: it ? it.id : "", title: it ? C.itemTitle(it) : "",
    tagId: it ? it.tagId : "",
    tagName: it ? tagName(it.tagId) : "",
    amount: it ? it.amount : "",
    balance: it ? C.balanceText(it) : "",
    deletedAt: it ? it.deletedAt : 0, purgedAt: 0,
    detail: detail || "", snapshot: "", affectedIds: [] });
  state.data.log = C.mergeLogs(state.data.log, []);
}
function tagName(tagId) {
  const t = state.data.tags.find((x) => x.id === tagId);
  return t ? t.name : "Untagged";
}

// ---------- screens ----------
function render() {
  syncHistory();
  $app.innerHTML = "";
  if (!state) return renderCover();
  switch (view.name) {
    case "pin": return renderPin();
    case "join": return renderJoin();
    case "home": return renderHome();
    case "list": return renderList();
    case "detail": return renderDetail();
    case "barcode": return renderBarcodeScreen();
    case "original": return renderOriginal();
    case "settings": return renderSettings();
    default: return renderHome();
  }
}
function topbar(title, backView) {
  const bar = el("div", "topbar");
  if (backView) {
    const b = el("button", "iconbtn", "‹");
    b.onclick = () => { view = backView; render(); };
    bar.appendChild(b);
  }
  const t = el("div", "title");
  t.appendChild(el("h1", null, title));
  bar.appendChild(t);
  return bar;
}

async function renderCover() {
  const wrap = el("div", "cover");
  const img = el("img", "appicon");
  img.src = "icon-180.png"; img.alt = "";
  wrap.appendChild(img);
  wrap.appendChild(el("h1", null, "Barcode Wallet"));
  wrap.appendChild(el("p", "muted", "Version " + APP_VERSION + " · member app"));
  const pane = el("div", "pane");
  pane.style.textAlign = "left";
  const meta = await kvGet("meta");
  const pass = el("input");
  pass.type = "password";
  pass.autocomplete = meta ? "current-password" : "new-password";
  pass.placeholder = meta ? "Passphrase" : "Choose a passphrase (8+ characters)";
  const err = el("p", "err", "");
  pane.appendChild(el("label", null, meta ? "Unlock" : "First use — set passphrase"));
  pane.appendChild(pass);
  if (!meta) {
    const pass2 = el("input");
    pass2.type = "password";
    pass2.placeholder = "Repeat passphrase";
    pane.appendChild(pass2);
    pane.appendChild(btn("Create wallet 🔒", "primary", async () => {
      if (pass.value.length < 8) { err.textContent = "Passphrase needs 8+ characters"; return; }
      if (pass.value !== pass2.value) { err.textContent = "Passphrases do not match"; return; }
      const salt = C.randomBytes(16);
      const meta = C.vaultMeta(C.b64url(salt));
      await kvSet("meta", meta);
      vaultKeyRaw = await C.derivePassphraseKey(
        pass.value, salt, meta.crypto);
      state = freshState();
      await saveNow();
      // Order: passphrase → pin admin key → join group.
      view = { name: "pin", existing: false };
      render();
    }));
  } else {
    pane.appendChild(btn("Unlock 🔓", "primary", async () => {
      try {
        const checkedMeta = C.validateVaultMeta(meta);
        const salt = C.unb64url(checkedMeta.salt);
        const key = await C.derivePassphraseKey(
          pass.value, salt, checkedMeta.crypto);
        const sealed = C.unb64url(await kvGet("vault"));
        const plain = await C.open(key, sealed, C.VAULT_AAD);
        vaultKeyRaw = key;
        state = deserializeState(new TextDecoder().decode(plain));
        if (checkedMeta.legacy) {
          // Pre-v0.3 vault: stamp algorithm IDs into meta
          // and the inner state on this unlock.
          await kvSet("meta", C.vaultMeta(checkedMeta.salt));
          await saveNow();
        }
        C.applyAutoLock(state.data.items, state.data.autoLock, Date.now());
        lastActivity = Date.now();
        if (!state.pinnedKey) {
          // New wallet not yet pinned, or a v0.1 vault:
          // pin before join / sync / update.
          view = { name: "pin", existing: C.inGroup(state.sync) };
          render();
        } else {
          view = { name: C.inGroup(state.sync) ? "home" : "join" };
          render();
          if (C.inGroup(state.sync)) syncNow(false);
        }
      } catch (e) {
        err.textContent = e.unsupportedAlgorithm
          ? e.message : "Wrong passphrase";
      }
    }));
  }
  pane.appendChild(err);
  pane.appendChild(el("p", "small muted",
    "Your codes stay encrypted on this phone. " +
    "Sync is end-to-end encrypted; the relay sees ciphertext only."));
  wrap.appendChild(pane);
  $app.appendChild(wrap);
  pass.focus();
}

function drawQr(canvas, text) {
  const q = qrMatrix(text);
  const quiet = 4;
  const scale = Math.max(2, Math.floor(340 / (q.size + quiet * 2)));
  const dim = (q.size + quiet * 2) * scale;
  canvas.width = dim; canvas.height = dim;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#fff"; ctx.fillRect(0, 0, dim, dim);
  ctx.fillStyle = "#000";
  for (let y = 0; y < q.size; y++) {
    for (let x = 0; x < q.size; x++) {
      if (q.modules[y][x]) {
        ctx.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
      }
    }
  }
}

// Pin the admin update-signing key. Required before
// joining; existing v0.1 vaults are prompted on unlock
// and cannot sync or update until pinned. The key can
// later change only via a signed rotation (Settings) or
// a full erase/reset.
function renderPin() {
  const existing = !!view.existing;
  $app.appendChild(topbar("Pin admin key", null));
  const pane = el("div", "pane");
  if (existing) {
    pane.appendChild(el("p", "warn",
      "⚠ This wallet has no pinned admin key yet. " +
      "Sync and app updates stay off until you pin it."));
  }
  pane.appendChild(el("p", null,
    "App updates must be signed by the group admin. " +
    "Get the admin public key code (BWPUB1.…) from the " +
    "admin Android phone, paste or scan it here, then " +
    "check the fingerprint words match the admin phone " +
    "exactly before pinning."));
  pane.appendChild(el("label", null, "Admin public key code"));
  const code = el("textarea");
  code.rows = 3;
  code.placeholder = "Paste BWPUB1.… code here";
  if (pinCandidate) code.value = pinCandidate.code;
  pane.appendChild(code);
  const err = el("p", "err", "");
  const result = el("div");
  const showCandidate = () => {
    result.innerHTML = "";
    if (!pinCandidate) return;
    result.appendChild(el("p", "small muted",
      "Fingerprint — compare with the admin phone:"));
    result.appendChild(el("div", "fpwords", pinCandidate.words));
    result.appendChild(el("p", "small muted",
      "Key hash " + pinCandidate.hash +
      ". Only pin if the words and hash match the admin phone."));
    result.appendChild(btn("Words match — pin this key", "primary",
      async () => {
        state.pinnedKey = C.pinnedKeyRecord(
          pinCandidate.code, Date.now());
        pinCandidate = null;
        await saveNow();
        toast("Admin key pinned");
        view = { name: C.inGroup(state.sync) ? "home" : "join" };
        render();
        if (C.inGroup(state.sync)) syncNow(false);
      }));
  };
  const checkCode = async (text) => {
    err.textContent = "";
    try {
      const raw = C.parseBwpub(text);
      if (!await C.validatePinnedKey(raw)) {
        throw new Error("That code is not a valid P-256 key");
      }
      const fp = await C.keyFingerprint(raw);
      pinCandidate = { raw, code: C.bwpubCode(raw),
        words: fp.words, hash: fp.hash };
      code.value = pinCandidate.code;
      showCandidate();
    } catch (e) {
      pinCandidate = null;
      result.innerHTML = "";
      err.textContent = e.message;
    }
  };
  pane.appendChild(btn("Check code", "blue", () => checkCode(code.value)));
  if ("BarcodeDetector" in window && navigator.mediaDevices) {
    pane.appendChild(btn("Scan admin key QR with camera", "blue",
      () => scanQr((text) => { code.value = text; checkCode(text); },
        err, "Scan admin key")));
  } else {
    pane.appendChild(el("p", "small muted",
      "Camera QR scanning is not available in this browser — paste the code instead."));
  }
  pane.appendChild(err);
  pane.appendChild(result);
  $app.appendChild(pane);
  if (existing) {
    $app.appendChild(btn("Not now", "", () => {
      pinCandidate = null;
      view = { name: "home" };
      render();
    }));
    $app.appendChild(el("p", "small muted",
      "Codes stay viewable offline. Sync and updates " +
      "remain off until the admin key is pinned."));
  }
  $app.appendChild(btn("Lock", "", () => { saveNow(); lock(); }));
  showCandidate();
}

async function renderJoin() {
  if (!state.pinnedKey) {
    view = { name: "pin", existing: false };
    return render();
  }
  $app.appendChild(topbar("Join group", C.inGroup(state.sync) ? { name: "home" } : null));
  const s = state.sync;
  if (!s.devicePubB64) {
    const id = await C.newDeviceIdentity();
    s.devicePubB64 = id.pubB64;
    s.devicePrivJwk = id.privJwk;
    save();
  }
  const pane = el("div", "pane");
  pane.appendChild(el("p", null,
    "1. Name this phone. 2. Show the join code to the group admin. " +
    "3. Scan or paste the admin's response code."));
  pane.appendChild(el("label", null, "Device name"));
  const name = el("input");
  name.type = "text";
  name.value = s.deviceName || "iPhone";
  pane.appendChild(name);
  const qrbox = el("div", "qrbox");
  const canvas = el("canvas");
  qrbox.appendChild(canvas);
  const fp = el("div", "fpwords", "");
  const refreshQr = async () => {
    s.deviceName = name.value.trim() || "iPhone";
    save();
    drawQr(canvas, C.joinRequestPayload(s));
    fp.textContent = await C.fingerprintWords(s.devicePubB64);
  };
  name.onchange = refreshQr;
  pane.appendChild(qrbox);
  pane.appendChild(el("p", "small muted",
    "Check these words match what the admin phone shows:"));
  pane.appendChild(fp);
  pane.appendChild(btn("Copy join code", "", async () => {
    await navigator.clipboard.writeText(C.joinRequestPayload(s));
    toast("Join code copied");
  }));
  pane.appendChild(el("label", null, "Admin response code"));
  const resp = el("textarea");
  resp.rows = 3;
  resp.placeholder = "Paste BWJOIN2.… response here";
  pane.appendChild(resp);
  const err = el("p", "err", "");
  const doJoin = async (payload) => {
    try {
      await C.acceptJoinResponse(s, payload);
      await saveNow();
      toast("Joined " + (s.groupName || "group"));
      view = { name: "home" };
      render();
      syncNow(false);
    } catch (e) {
      err.textContent = e.message;
    }
  };
  pane.appendChild(btn("Join with response code", "primary",
    () => doJoin(resp.value)));
  if ("BarcodeDetector" in window && navigator.mediaDevices) {
    pane.appendChild(btn("Scan response QR with camera", "blue",
      () => scanQr(doJoin, err, "Scan admin response")));
  } else {
    pane.appendChild(el("p", "small muted",
      "Camera QR scanning is not available in this browser — paste the response code instead."));
  }
  pane.appendChild(err);
  $app.appendChild(pane);
  refreshQr();
}

async function scanQr(onCode, errEl, title) {
  let stream = null;
  try {
    const detector = new BarcodeDetector({ formats: ["qr_code"] });
    stream = await navigator.mediaDevices.getUserMedia(
      { video: { facingMode: "environment" } });
    const back = el("div", "modal-back");
    const modal = el("div", "modal");
    modal.appendChild(el("h2", null, title || "Scan QR"));
    const video = el("video", "scan");
    video.srcObject = stream;
    video.playsInline = true;
    await video.play();
    modal.appendChild(video);
    let unregister = () => {};
    const stop = () => {
      unregister();
      stream.getTracks().forEach((t) => t.stop());
      back.remove();
    };
    unregister = registerModal(stop);
    modal.appendChild(btn("Cancel", "", stop));
    back.appendChild(modal);
    $modal.appendChild(back);
    const tick = async () => {
      if (!back.isConnected) return;
      try {
        const codes = await detector.detect(video);
        if (codes.length) {
          stop();
          onCode(codes[0].rawValue);
          return;
        }
      } catch (e) { /* keep scanning */ }
      requestAnimationFrame(tick);
    };
    tick();
  } catch (e) {
    if (stream) stream.getTracks().forEach((t) => t.stop());
    errEl.textContent = "Camera unavailable: " + e.message;
  }
}

function liveItems() {
  return state.data.items.filter((it) => !it.deleted);
}
function expiringSoon() {
  const now = Date.now();
  return liveItems().filter((it) => {
    if (it.used || !it.expiry) return false;
    const t = Date.parse(it.expiry + "T23:59:59");
    return !isNaN(t) && t - now < 30 * 24 * 3600 * 1000;
  }).sort((a, b) => a.expiry < b.expiry ? -1 : 1);
}
function sortedCodes(items) {
  return [...items].sort((a, b) => {
    if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
    return a.displayDate - b.displayDate;
  });
}
function codeRow(it, opts) {
  opts = opts || {};
  const row = el("div", "coderow" + (it.used ? " used" : ""));
  const marker = el("button",
    "marker " + (it.marker ? "has-marker" : "no-marker"),
    it.marker ? C.MARKER_EMOJI[it.marker] : "☆");
  marker.title = "Marker";
  marker.setAttribute("aria-label",
    "Marker, current marker " + (it.marker || "none") +
    ", tap to change marker");
  marker.onclick = (e) => {
    e.stopPropagation();
    const order = ["", "star", "heart", "money", "face", "gift", "ticket"];
    it.marker = order[(order.indexOf(it.marker) + 1) % order.length];
    it.updatedAt = Date.now();
    markDirty();
    render();
  };
  row.appendChild(marker);
  const tag = state.data.tags.find((t) => t.id === it.tagId);
  row.appendChild(tagTile(tag));
  const name = el("div", "cname");
  name.appendChild(el("div", "t1", C.itemTitle(it)));
  const bits = [];
  const bal = C.balanceText(it);
  if (bal) bits.push({ text: bal });
  else if (it.amount) bits.push({ text: it.amount });
  bits.push({ text: tagName(it.tagId) });
  if (it.expiry) {
    // Expiry red survives Used dimming: an urgent
    // expiry (past, or within 30 days) stays red and
    // bold even on a used row.
    const t = Date.parse(it.expiry + "T23:59:59");
    const urgent = !isNaN(t) &&
      t - Date.now() < 30 * 24 * 3600 * 1000;
    bits.push({ text: "expires " + it.expiry,
      cls: urgent ? "expiry-urgent" : "" });
  }
  bits.push({ text: fmtDate(it.displayDate) });
  if (it.used) bits.push({ text: "Used " + fmtDate(it.usedAt) });
  if (it.needsVerify) bits.push({ text: "To verify" });
  const t2 = el("div", "t2");
  if (it.used) t2.appendChild(el("span", "used-pill", "USED"));
  bits.forEach((bit, i) => {
    if (i || it.used) t2.appendChild(document.createTextNode(" · "));
    t2.appendChild(el("span", bit.cls || null, bit.text));
  });
  name.appendChild(t2);
  row.appendChild(name);
  if (it.protectedCode) row.appendChild(el("span", "lockmark", "🔒"));
  if (it.used && !opts.bin) {
    const revive = el("button", "revive", "Revive");
    revive.onclick = async (e) => {
      e.stopPropagation();
      if (!await gateItem(it)) return;
      const prev = itemStateSnap(it);
      it.used = false; it.usedAt = 0; it.updatedAt = Date.now();
      logAction("revived", it);
      markDirty(); render();
      showUndo("Revived", () => undoToState(it, prev, "used"));
    };
    row.appendChild(revive);
  }
  if (opts.bin) {
    const restore = el("button", "revive", "Restore");
    restore.onclick = async (e) => {
      e.stopPropagation();
      if (!await gateItem(it)) return;
      const prev = itemStateSnap(it);
      it.deleted = false; it.deletedAt = 0; it.updatedAt = Date.now();
      logAction("restored", it);
      markDirty(); render();
      showUndo("Restored", () => undoToState(it, prev, "deleted"));
    };
    row.appendChild(restore);
  }
  row.onclick = async () => {
    if (!await gateItem(it)) return;
    view = { name: "detail", itemId: it.id,
      back: opts.back || { name: "home" } };
    render();
  };
  return row;
}

function renderHome() {
  const s = state.sync;
  const bar = topbar(s.groupName || "Barcode Wallet", null);
  const syncBtn = el("button", "iconbtn", syncing ? "…" : "⟳");
  syncBtn.title = "Sync now";
  syncBtn.onclick = () => syncNow(true);
  const gear = el("button", "iconbtn");
  gear.appendChild(gearIcon());
  gear.title = "Settings";
  gear.setAttribute("aria-label", "Settings");
  gear.onclick = () => { view = { name: "settings" }; render(); };
  const lockBtn = el("button", "iconbtn", "🔓");
  lockBtn.title = "Lock";
  lockBtn.onclick = () => { saveNow(); lock(); };
  bar.append(syncBtn, gear, lockBtn);
  $app.appendChild(bar);
  if (s.lastStatus) {
    $app.appendChild(el("p", "small muted",
      (syncing ? "Syncing… " : "") + s.lastStatus +
      (s.lastSyncAt ? " · " + new Date(s.lastSyncAt).toLocaleTimeString() : "")));
  }
  if (!state.pinnedKey) {
    const warn = el("div", "pane");
    warn.appendChild(el("p", "warn",
      "⚠ Admin key not pinned — sync and updates are off."));
    warn.appendChild(btn("Pin admin key", "primary", () => {
      view = { name: "pin", existing: C.inGroup(state.sync) };
      render();
    }));
    $app.appendChild(warn);
  }
  if (swWarning) $app.appendChild(swWarningPane());
  if (pendingUpdate) {
    const pane = el("div", "pane");
    pane.appendChild(el("p", null,
      "Signed update " + pendingUpdate.manifest.versionName +
      " is verified and ready in Settings."));
    pane.appendChild(btn("Open Settings", "blue", () => {
      view = { name: "settings" }; render();
    }));
    $app.appendChild(pane);
  }
  if (!C.inGroup(s)) {
    const pane = el("div", "pane");
    pane.appendChild(el("p", null, "Not in a group yet."));
    pane.appendChild(btn("Join group", "primary",
      () => { view = { name: "join" }; render(); }));
    $app.appendChild(pane);
    return;
  }
  const live = liveItems();
  // Home layout (v0.10, Android v0.45 parity): one
  // full-width Expiring soon bar, Tag pane, tag groups,
  // then To verify / All codes / Untagged / Recycle
  // bin full-width bars below the groups. No Add
  // bar: codes are added on Android and sync here.
  const mkBar = (parent, cls, label, count, listView) => {
    const b = el("button", "bar " + cls);
    b.type = "button";
    b.setAttribute("aria-label", label + ", " + count);
    b.appendChild(el("span", "barlabel", label));
    b.appendChild(el("span", "count", String(count)));
    b.onclick = () => { view = listView; render(); };
    parent.appendChild(b);
  };
  const exp = expiringSoon();
  const expiryBar = el("div", "homebars");
  $app.appendChild(expiryBar);
  mkBar(expiryBar, "expiring", "Expiring soon", exp.length,
    { name: "list", kind: "expiring", title: "Expiring soon" });
  // Tag glass pane (v0.10, Android v0.44/v0.45
  // parity): member app has no Add tag / Arrange,
  // so Expand all / Collapse all icon-only
  // rectangles fill the pane, long-press tooltip.
  const tagPane = el("section", "glasspane tagpane");
  tagPane.setAttribute("aria-label", "Tag");
  tagPane.appendChild(el("div", "panetitle", "Tag"));
  const tagBtns = el("div", "tagpane-btns");
  const mkTagBtn = (up, label, fn) => {
    const b = el("button", "tagpane-btn");
    b.type = "button";
    b.appendChild(chevronIcon(up));
    b.setAttribute("aria-label", label);
    longPressTip(b, label);
    b.onclick = fn;
    tagBtns.appendChild(b);
  };
  mkTagBtn(false, "Expand all tag groups", () => {
    for (const cat of state.data.categories) expandedGroups.add(cat.id);
    render();
  });
  mkTagBtn(true, "Collapse all tag groups", () => {
    expandedGroups.clear();
    render();
  });
  tagPane.appendChild(tagBtns);
  $app.appendChild(tagPane);
  const liveCount = live.length;
  const untaggedCount = live.filter((it) => !it.tagId).length;
  const verifyCount = live.filter((it) => it.needsVerify).length;
  const binCount = state.data.items.filter((it) => it.deleted).length;

  // Tag groups, collapsed by default, empty hidden.
  const cats = [...state.data.categories]
    .sort((a, b) => a.sortOrder - b.sortOrder);
  for (const cat of cats) {
    const tags = state.data.tags
      .filter((t) => (t.categoryId || "cat-other") === cat.id)
      .sort((a, b) => a.sortOrder - b.sortOrder)
      .filter((t) => live.some((it) => it.tagId === t.id));
    if (!tags.length) continue;
    const open = expandedGroups.has(cat.id);
    const group = el("div", "group" + (open ? " open" : ""));
    if (cat.colour) group.style.borderColor = colourCss(cat.colour);
    const head = el("div", "grouphead");
    head.appendChild(el("span", "gname", cat.name));
    const minis = el("span", "minilogos");
    for (const t of tags.slice(0, 5)) minis.appendChild(tagTile(t, true));
    head.appendChild(minis);
    const count = live.filter((it) =>
      tags.some((t) => t.id === it.tagId)).length;
    head.appendChild(el("span", "count", String(count)));
    head.appendChild(el("span", null, open ? "▾" : "▸"));
    head.onclick = () => {
      if (open) expandedGroups.delete(cat.id);
      else expandedGroups.add(cat.id);
      render();
    };
    group.appendChild(head);
    if (open) {
      for (const t of tags) {
        const row = el("div", "tagrow");
        row.appendChild(tagTile(t));
        const nm = el("div", "tname", t.name);
        nm.style.fontWeight = "650";
        row.appendChild(nm);
        if (live.some((it) => it.tagId === t.id && it.protectedCode)) {
          row.appendChild(el("span", "lockmark", "🔒"));
        }
        row.appendChild(el("span", "count",
          String(live.filter((it) => it.tagId === t.id).length)));
        row.onclick = () => {
          view = { name: "list", kind: "tag", tagId: t.id, title: t.name };
          render();
        };
        group.appendChild(row);
      }
    }
    $app.appendChild(group);
  }
  const belowBars = el("div", "homebars belowbars");
  $app.appendChild(belowBars);
  if (verifyCount) {
    mkBar(belowBars, "verify", "To verify", verifyCount,
      { name: "list", kind: "verify", title: "To verify" });
  }
  mkBar(belowBars, "allcodes", "All codes", liveCount,
    { name: "list", kind: "all", title: "All codes" });
  mkBar(belowBars, "untagged", "Untagged", untaggedCount,
    { name: "list", kind: "untagged", title: "Untagged" });
  mkBar(belowBars, "bin", "Recycle bin", binCount,
    { name: "list", kind: "bin", title: "Recycle bin" });
}

function renderList() {
  $app.appendChild(topbar(view.title, { name: "home" }));
  let items;
  if (view.kind === "expiring") items = expiringSoon();
  else if (view.kind === "all") items = sortedCodes(liveItems());
  else if (view.kind === "untagged") {
    items = sortedCodes(liveItems().filter((it) => !it.tagId));
  } else if (view.kind === "verify") {
    items = sortedCodes(liveItems().filter((it) => it.needsVerify));
  } else if (view.kind === "bin") {
    items = state.data.items.filter((it) => it.deleted)
      .sort((a, b) => b.deletedAt - a.deletedAt);
  } else {
    items = sortedCodes(liveItems().filter((it) => it.tagId === view.tagId));
  }
  const pane = el("div", "pane");
  pane.style.padding = "4px 0";
  if (!items.length) {
    pane.appendChild(el("p", "muted", "Nothing here."));
    pane.style.padding = "14px";
  }
  for (const it of items) {
    pane.appendChild(codeRow(it,
      { bin: view.kind === "bin", back: { ...view } }));
  }
  $app.appendChild(pane);
  if (view.kind === "bin") {
    $app.appendChild(el("p", "small muted",
      "Purge is done on the admin Android phone (fingerprint). " +
      "Restore works here."));
  }
}

function getItem(id) {
  return state.data.items.find((it) => it.id === id);
}
// Rendered barcode canvas for an item (detail inline
// and the clean full barcode screen share this).
// Throws for formats this PWA cannot re-render
// (Aztec / Data Matrix / PDF417): callers fall back
// to the original image and value text.
function barcodeCanvasFor(it) {
  const r = renderBarcode(it.barcodeValue,
    it.barcodeFormat || "CODE_128");
  const canvas = el("canvas");
  if (r.type === "qr") {
    drawQr(canvas, it.barcodeValue);
  } else {
    const quiet = 12;
    const scale = Math.max(2,
      Math.floor(520 / (r.modules.length + quiet * 2)));
    canvas.width = (r.modules.length + quiet * 2) * scale;
    canvas.height = 170;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#fff";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "#000";
    r.modules.forEach((m, i) => {
      if (m) ctx.fillRect((i + quiet) * scale, 8,
        scale, canvas.height - 16);
    });
  }
  return canvas;
}


// Long-press tooltip (v0.10): title alone does not
// show on iPhone, so a held press toasts the label
// and suppresses the click that follows.
function longPressTip(btnEl, text) {
  btnEl.title = text;
  let timer = null, fired = false;
  btnEl.addEventListener("touchstart", () => {
    fired = false;
    timer = setTimeout(() => { fired = true; toast(text, 2200); }, 520);
  }, { passive: true });
  const cancel = () => { if (timer) clearTimeout(timer); timer = null; };
  btnEl.addEventListener("touchend", cancel);
  btnEl.addEventListener("touchmove", cancel);
  btnEl.addEventListener("click", (e) => {
    if (fired) { e.preventDefault(); e.stopImmediatePropagation(); fired = false; }
  }, true);
  return btnEl;
}
function chevronIcon(up) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "tagpane-icon");
  svg.setAttribute("aria-hidden", "true");
  for (const y of [7, 14]) {
    const path = document.createElementNS(NS, "path");
    path.setAttribute("d", up
      ? `M5 ${y + 4}l7-5 7 5` : `M5 ${y}l7 5 7-5`);
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", "currentColor");
    path.setAttribute("stroke-width", "2.4");
    path.setAttribute("stroke-linecap", "round");
    path.setAttribute("stroke-linejoin", "round");
    svg.appendChild(path);
  }
  return svg;
}
// Pinch zoom viewport (v0.10, Android v0.46 parity):
// two-finger pinch 50%-300% of fit on generated
// barcode + original image, pan when zoomed in,
// double-tap resets to fit, shrink recentres in the
// white quiet zone. Single finger at fit still
// scrolls the page; no marker overlay ever.
function zoomWrap(content, cls) {
  const view = el("div", "zoom-viewport " + (cls || ""));
  const inner = el("div", "zoom-inner");
  if (Array.isArray(content)) content.forEach((n) => inner.appendChild(n));
  else inner.appendChild(content);
  view.appendChild(inner);
  let scale = 1, tx = 0, ty = 0;
  let pinchDist = 0, pinchScale = 1, panX = 0, panY = 0;
  let lastTap = 0, suppressClick = false;
  const apply = () => {
    const r = view.getBoundingClientRect();
    const c = C.zoomPanClamp(scale, tx, ty, r.width, r.height);
    scale = c.scale; tx = c.tx; ty = c.ty;
    inner.style.transform =
      `translate(${tx}px, ${ty}px) scale(${scale})`;
    view.dataset.zoom = scale.toFixed(2);
  };
  const dist = (t) => Math.hypot(
    t[0].clientX - t[1].clientX, t[0].clientY - t[1].clientY);
  view.addEventListener("touchstart", (e) => {
    if (e.touches.length === 2) {
      pinchDist = dist(e.touches); pinchScale = scale;
      suppressClick = true;
    } else if (e.touches.length === 1 && scale > 1) {
      panX = e.touches[0].clientX - tx;
      panY = e.touches[0].clientY - ty;
    }
  }, { passive: true });
  view.addEventListener("touchmove", (e) => {
    if (e.touches.length === 2 && pinchDist > 0) {
      e.preventDefault();
      scale = C.zoomClamp(pinchScale * dist(e.touches) / pinchDist);
      apply();
    } else if (e.touches.length === 1 && scale > 1) {
      e.preventDefault();
      tx = e.touches[0].clientX - panX;
      ty = e.touches[0].clientY - panY;
      apply();
    }
  }, { passive: false });
  view.addEventListener("touchend", (e) => {
    if (e.touches.length < 2) pinchDist = 0;
    if (e.changedTouches.length === 1 && e.touches.length === 0) {
      const now = Date.now();
      if (now - lastTap < 320) {
        scale = 1; tx = 0; ty = 0; apply();
        suppressClick = true; lastTap = 0;
      } else lastTap = now;
    }
  });
  view.addEventListener("click", (e) => {
    if (suppressClick || scale !== 1) {
      e.preventDefault(); e.stopImmediatePropagation();
      suppressClick = false;
    }
  }, true);
  view._zoomReset = () => { scale = 1; tx = 0; ty = 0; apply(); };
  return view;
}
// Proper toothed gear (v0.9): 8 trapezoid teeth ring
// + centre hole, never sun/brightness rays.
function gearIcon() {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 48 48");
  svg.setAttribute("class", "gear-icon");
  svg.setAttribute("aria-hidden", "true");
  let d = "";
  for (let i = 0; i < 8; i++) {
    const a = i * Math.PI / 4;
    const angs = [a - .30, a - .16, a + .16, a + .30];
    const rads = [11.5, 16, 16, 11.5];
    angs.forEach((ang, j) => {
      const x = 24 + rads[j] * Math.cos(ang);
      const y = 24 + rads[j] * Math.sin(ang);
      d += (i === 0 && j === 0 ? "M" : "L") +
        x.toFixed(2) + " " + y.toFixed(2);
    });
  }
  d += "Z";
  const ring = document.createElementNS(NS, "path");
  ring.setAttribute("d", d);
  ring.setAttribute("fill", "currentColor");
  svg.appendChild(ring);
  const hole = document.createElementNS(NS, "circle");
  hole.setAttribute("cx", "24"); hole.setAttribute("cy", "24");
  hole.setAttribute("r", "5.2");
  hole.setAttribute("fill", "var(--glass-strong)");
  hole.setAttribute("stroke", "currentColor");
  hole.setAttribute("stroke-width", "2.2");
  svg.appendChild(hole);
  return svg;
}
// Hollow solid-line star: the Re-marker square's icon
// when the code has no marker yet.
function solidStarIcon() {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "solid-star");
  svg.setAttribute("aria-hidden", "true");
  const star = document.createElementNS(NS, "polygon");
  star.setAttribute("points",
    "12,2.5 14.9,8.6 21.5,9.3 16.6,13.8 18,20.4 " +
    "12,17 6,20.4 7.4,13.8 2.5,9.3 9.1,8.6");
  star.setAttribute("fill", "none");
  star.setAttribute("stroke", "currentColor");
  star.setAttribute("stroke-width", "1.8");
  star.setAttribute("stroke-linejoin", "round");
  svg.appendChild(star);
  return svg;
}
// v0.8/v0.9 filled/hollow state icons (SVG,
// currentColor via CSS class): locked/pinned-at-top
// full-colour filled, unlocked/not-at-top hollow.
function stateIcon(kind, filled) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class",
    "state-icon " + kind + (filled ? " filled" : " hollow"));
  svg.setAttribute("aria-hidden", "true");
  const add = (tag, attrs) => {
    const n = document.createElementNS(NS, tag);
    for (const k in attrs) n.setAttribute(k, attrs[k]);
    svg.appendChild(n);
  };
  if (kind === "lock") {
    add("path", { d: filled
      ? "M7 11V8a5 5 0 0 1 10 0v3"
      : "M7 11V8a5 5 0 0 1 9.6-2",
      fill: "none", stroke: "currentColor",
      "stroke-width": filled ? "2.6" : "1.8",
      "stroke-linecap": "round" });
    add("rect", { x: "5.5", y: "11", width: "13",
      height: "9", rx: "2",
      fill: filled ? "currentColor" : "none",
      stroke: "currentColor", "stroke-width": "1.8" });
    if (filled) add("circle", { cx: "12", cy: "15.5",
      r: "1.7", fill: "var(--glass-strong)" });
    else add("circle", { cx: "12", cy: "15.5", r: "1.4",
      fill: "none", stroke: "currentColor",
      "stroke-width": "1.4" });
  } else { // moveTop: arrow up to a top bar
    if (filled) {
      add("rect", { x: "4", y: "3", width: "16",
        height: "3", rx: "1.5", fill: "currentColor" });
      add("path", { d: "M12 7l6 6h-3.5v8h-5v-8H6z",
        fill: "currentColor",
        "stroke-linejoin": "round" });
    } else {
      add("path", { d: "M5 5h14M12 20V9M7 13l5-4.5L17 13",
        fill: "none", stroke: "currentColor",
        "stroke-width": "1.9",
        "stroke-linecap": "round",
        "stroke-linejoin": "round" });
    }
  }
  return svg;
}
// Marker picker: all markers at once, one tap
// chooses; current full-colour, others hollow/muted.
function markerPicker(it) {
  const back = el("div", "modal-back");
  const modal = el("div", "modal");
  modal.setAttribute("role", "dialog");
  modal.setAttribute("aria-label", "Choose marker");
  modal.appendChild(el("h2", null, "Marker for this code"));
  const grid = el("div", "marker-picker");
  let unregister = () => {};
  const close = () => { unregister(); back.remove(); };
  const pick = (id) => {
    it.marker = id;
    it.updatedAt = Date.now();
    markDirty();
    close();
    render();
    toast(id ? C.MARKER_EMOJI[id] + " " +
      C.MARKER_LABELS[id] + " marker set"
      : "Marker removed");
  };
  const none = el("button",
    "marker-choice" + (!it.marker ? " current" : " hollow"),
    "☆ None");
  none.type = "button";
  none.setAttribute("aria-pressed", !it.marker ? "true" : "false");
  none.onclick = () => pick("");
  grid.appendChild(none);
  for (const id of C.MARKER_IDS) {
    const cur = it.marker === id;
    const b = el("button",
      "marker-choice marker-" + id +
      (cur ? " current" : " hollow"),
      C.MARKER_EMOJI[id] + " " + C.MARKER_LABELS[id]);
    b.type = "button";
    b.setAttribute("aria-pressed", cur ? "true" : "false");
    b.setAttribute("aria-label", C.MARKER_LABELS[id] +
      " marker" + (cur ? ", current choice" : ""));
    b.onclick = () => pick(id);
    grid.appendChild(b);
  }
  modal.appendChild(grid);
  modal.appendChild(btn("Cancel", "", close));
  back.appendChild(modal);
  $modal.appendChild(back);
  unregister = registerModal(close);
}
// One equal square in the detail square row: icon,
// label and visible state, with the state also in
// the accessibility label (and aria-pressed for the
// toggle squares, Lock and Pin).
function squareBtn(cls, icon, label, status, ariaLabel,
    pressed, onclick) {
  const b = el("button", "square-btn " + cls);
  b.type = "button";
  b.setAttribute("aria-label", ariaLabel);
  if (pressed != null) {
    b.setAttribute("aria-pressed", pressed ? "true" : "false");
  }
  const ic = el("span", "square-icon");
  ic.setAttribute("aria-hidden", "true");
  if (typeof icon === "string") ic.textContent = icon;
  else ic.appendChild(icon);
  b.appendChild(ic);
  b.appendChild(el("span", "square-label", label));
  b.appendChild(el("span", "square-status", status));
  b.onclick = onclick;
  return b;
}
function renderDetail() {
  const it = getItem(view.itemId);
  if (!it) { view = { name: "home" }; return render(); }
  if (it.protectedCode && unlockedItemId !== it.id) {
    view = view.back || { name: "home" };
    return render();
  }
  const bar = topbar(C.itemTitle(it), view.back || { name: "home" });
  $app.appendChild(bar);
  // Using | Used slider (existing status control).
  const slider = el("div", "slider");
  const using = el("button", it.used ? "" : "on", "Using");
  const used = el("button", it.used ? "on used-on" : "", "Used");
  using.setAttribute("aria-pressed", it.used ? "false" : "true");
  used.setAttribute("aria-pressed", it.used ? "true" : "false");
  using.onclick = () => {
    if (!it.used) return;
    const prev = itemStateSnap(it);
    it.used = false; it.usedAt = 0; it.updatedAt = Date.now();
    logAction("revived", it); markDirty(); render();
    showUndo("Revived", () => undoToState(it, prev, "used"));
  };
  used.onclick = () => {
    if (it.used) return;
    const prev = itemStateSnap(it);
    it.used = true; it.usedAt = Date.now(); it.updatedAt = Date.now();
    if (it.needsVerify) { it.needsVerify = false; it.verifiedAt = Date.now(); }
    logAction("used", it); markDirty(); render();
    showUndo("Marked used", () => undoToState(it, prev, "revived"));
  };
  slider.append(using, used);
  $app.appendChild(slider);

  // Detail order (v0.8 parity): barcode / original
  // immediately, PIN code then Show original, Spend
  // + Current amount, the Re-marker / Lock / Pin
  // square row, then bin / restore below. No Re-tag
  // or Edit exists in this member PWA, so no such
  // square or button is invented. The inline barcode
  // carries no marker; tap it for the clean full
  // barcode screen. A protected code only reaches
  // this screen after the PIN gate above.
  let barcodeShown = false;
  if (it.barcodeValue) {
    try {
      const paneBtn = el("div",
        "barcode-screen detail-barcode");
      paneBtn.setAttribute("role", "button");
      paneBtn.tabIndex = 0;
      paneBtn.setAttribute("aria-label",
        "Barcode, pinch to zoom, tap to show full screen");
      paneBtn.appendChild(zoomWrap([
        barcodeCanvasFor(it),
        el("span", "barcode-value", it.barcodeValue)]));
      paneBtn.onclick = () => {
        view = { name: "barcode", itemId: it.id,
          back: { ...view } };
        render();
      };
      $app.appendChild(paneBtn);
      barcodeShown = true;
    } catch (e) { /* fall through to the original */ }
  }
  if (!barcodeShown && it.imageB64) {
    const paneBtn = el("div", "detail-original");
    paneBtn.setAttribute("role", "button");
    paneBtn.tabIndex = 0;
    paneBtn.setAttribute("aria-label",
      "Original image, pinch to zoom, tap to show full screen");
    const img = el("img", "original-img");
    img.alt = "";
    img.src = "data:image/jpeg;base64," + it.imageB64;
    if (it.imageRotation) {
      img.style.transform =
        "rotate(" + it.imageRotation + "deg)";
    }
    const nodes = [img];
    if (it.barcodeValue) {
      nodes.push(el("span", "barcode-value", it.barcodeValue));
    }
    paneBtn.appendChild(zoomWrap(nodes));
    paneBtn.onclick = () => {
      view = { name: "original", itemId: it.id,
        back: { ...view } };
      render();
    };
    $app.appendChild(paneBtn);
  } else if (!barcodeShown && it.barcodeValue) {
    const pane = el("div", "barcode-screen");
    pane.appendChild(el("p", null,
      (it.barcodeFormat || "Barcode") +
      " cannot be re-rendered in this PWA — " +
      "use the original image."));
    pane.appendChild(
      el("div", "barcode-value", it.barcodeValue));
    $app.appendChild(pane);
  } else if (!barcodeShown && it.imageSize > 0) {
    $app.appendChild(el("p", "small muted",
      "Original image not downloaded yet — sync to fetch it."));
  }

  // PIN code button, then Show original. The PIN
  // stays hidden until the button is tapped (it is
  // no longer repeated in the info pane below).
  const pinRow = el("div", "btnrow detail-pair");
  if (it.pin) {
    let pinShown = false;
    const pinBtn = btn("PIN code", "", () => {
      pinShown = !pinShown;
      pinBtn.textContent = pinShown ? "PIN " + it.pin : "PIN code";
      pinBtn.setAttribute("aria-expanded",
        pinShown ? "true" : "false");
      pinBtn.setAttribute("aria-label", pinShown
        ? "PIN code shown: " + it.pin + ", tap to hide"
        : "PIN code, hidden, tap to show");
    });
    pinBtn.classList.add("pin-code-btn");
    pinBtn.setAttribute("aria-expanded", "false");
    pinBtn.setAttribute("aria-label",
      "PIN code, hidden, tap to show");
    pinRow.appendChild(pinBtn);
  }
  if (it.imageB64) {
    pinRow.appendChild(btn("Show original", "blue", () => {
      view = { name: "original", itemId: it.id,
        back: { ...view } };
      render();
    }));
  }
  if (pinRow.childNodes.length) $app.appendChild(pinRow);
  if (!it.imageB64 && it.imageSize > 0 && barcodeShown) {
    $app.appendChild(el("p", "small muted",
      "Original image not downloaded yet — sync to fetch it."));
  }

  // Spend + Current amount.
  const spendRow = el("div", "btnrow detail-pair");
  spendRow.appendChild(btn("Spend", "",
    () => spendDialog(it, false)));
  spendRow.appendChild(btn("Current amount", "",
    () => spendDialog(it, true)));
  $app.appendChild(spendRow);

  // Check balance inside the code, after Current
  // amount (v0.8). Protected gate already passed;
  // opens tag link externally, {code} only if set,
  // PIN never sent. Member cannot set tag links:
  // prompt to ask admin / set in tag settings.
  {
    const tag = state.data.tags.find((t) => t.id === it.tagId);
    const checkState = C.checkBalanceState(
      it.deleted, !!tag, tag && tag.checkUrl);
    if (checkState === "open") {
      $app.appendChild(btn("Check balance", "blue", () => {
        if (tag.checkUrl.includes("{code}") &&
            !confirm("This link includes the barcode number. Open it?")) {
          return;
        }
        const url = C.resolveCheckUrl(tag.checkUrl,
          it.barcodeValue);
        if (url) window.open(url, "_blank", "noopener");
      }));
    } else if (checkState === "setLink") {
      $app.appendChild(btn(
        "Check balance — set link in tag settings", "", () =>
          toast("Ask the group admin to set the " +
            "balance-check link in tag settings")));
    } else if (checkState === "disabled") {
      const b = btn("Check balance — tag this code first", "",
        () => {});
      b.disabled = true;
      b.setAttribute("aria-label",
        "Check balance unavailable, code is untagged");
      $app.appendChild(b);
    }
  }

  // Square row: Re-marker / Lock / Pin, equal
  // squares. Re-marker opens all-markers picker
  // (lists keep cycle); Lock keeps exact PIN rules
  // (wallet-PIN pad to protect, auto-lock threshold
  // blocks unprotect); Pin toggles the synced pinned
  // flag that already sorts pinned codes first.
  const squares = el("div", "square-row");
  squares.appendChild(squareBtn(
    "remark" + (it.marker ? " has-marker" : " no-marker"),
    it.marker ? C.MARKER_EMOJI[it.marker] : solidStarIcon(),
    "Re-marker",
    it.marker
      ? it.marker[0].toUpperCase() + it.marker.slice(1)
      : "None",
    "Re-marker, current marker " +
      (it.marker || "none") + ", tap to choose marker",
    null,
    () => markerPicker(it)));
  squares.appendChild(squareBtn(
    "lock" + (it.protectedCode ? " is-locked" : " is-unlocked"),
    stateIcon("lock", C.stateFilled(it.protectedCode)),
    "Lock",
    it.protectedCode ? "Locked" : "Unlocked",
    it.protectedCode
      ? "Lock, currently locked, " +
        "tap to remove PIN protection"
      : "Lock, currently unlocked, " +
        "tap to protect with wallet PIN",
    !!it.protectedCode,
    async () => {
      if (!it.protectedCode) {
        if (!state.data.pinVerifier) {
          toast("Ask the group admin to set the wallet PIN first");
          return;
        }
        if (await pinPad("Protect code",
            "Enter the wallet PIN")) {
          it.protectedCode = true;
          it.updatedAt = Date.now();
          unlockedItemId = it.id;
          logAction("code-protected", it);
          markDirty(); render();
        }
      } else {
        const r = C.autoLockReason(it, state.data.autoLock);
        if (r) {
          toast(r +
            " — cannot unprotect while over the threshold",
            4500);
          return;
        }
        if (await pinPad("Remove protection",
            "Enter the wallet PIN")) {
          it.protectedCode = false;
          it.updatedAt = Date.now();
          logAction("code-unprotected", it);
          markDirty(); render();
        }
      }
    }));
  squares.appendChild(squareBtn(
    "pin move-top" + (it.pinned ? " is-pinned" : " not-pinned"),
    stateIcon("moveTop", C.stateFilled(it.pinned)),
    "Move to top",
    it.pinned ? "Pinned at top" : "Not at top",
    it.pinned
      ? "Pinned at top, tap to move down"
      : "Move to top, tap to pin at top",
    !!it.pinned,
    () => {
      it.pinned = !it.pinned;
      it.pinnedAt = it.pinned ? Date.now() : 0;
      it.updatedAt = Date.now();
      markDirty();
      render();
    }));
  $app.appendChild(squares);

  // Bin / restore below the squares (no Edit in the
  // PWA). Restore here mirrors the recycle-bin list
  // row: same state change, log and undo bar.
  if (!it.deleted) {
    $app.appendChild(btn("Move to recycle bin", "danger", () => {
      const prev = itemStateSnap(it);
      it.deleted = true;
      it.deletedAt = Date.now();
      it.updatedAt = Date.now();
      logAction("deleted", it);
      markDirty();
      view = view.back || { name: "home" };
      render();
      showUndo("Moved to recycle bin",
        () => undoToState(it, prev, "restored"));
    }));
  } else {
    $app.appendChild(btn("Restore from recycle bin", "", () => {
      const prev = itemStateSnap(it);
      it.deleted = false;
      it.deletedAt = 0;
      it.updatedAt = Date.now();
      logAction("restored", it);
      markDirty();
      render();
      showUndo("Restored",
        () => undoToState(it, prev, "deleted"));
    }));
  }

  // Info pane below the actions.
  const pane = el("div", "pane");
  const kv = (k, v) => {
    if (!v) return;
    const row = el("div", "kv");
    row.appendChild(el("span", "k", k));
    row.appendChild(el("span", "v", v));
    pane.appendChild(row);
  };
  kv("Tag", tagName(it.tagId));
  kv("Amount", it.amount);
  kv("Balance", C.balanceText(it));
  kv("Expiry", it.expiry);
  kv("Added", fmtDate(it.displayDate));
  if (it.needsVerify) kv("Status", "To verify — check at the shop");
  if (it.notes) kv("Notes", it.notes);
  const reason = C.autoLockReason(it, state.data.autoLock);
  if (it.protectedCode && reason) {
    pane.appendChild(el("p", "warn", "🔒 Auto-locked: " + reason.toLowerCase()));
  } else if (it.protectedCode) {
    pane.appendChild(el("p", "muted", "🔒 Protected code"));
  }
  if (pane.childNodes.length) $app.appendChild(pane);

  if (it.spends.length) {
    const hist = el("div", "pane");
    hist.appendChild(el("h2", null, "History"));
    const sorted = [...it.spends].sort((a, b) => b.ts - a.ts);
    for (const sp of sorted) {
      const label = C.isBalanceUpdate(sp)
        ? "Balance updated to " +
          C.moneyText(C.currencySymbol(it), sp.balanceAfter)
        : "−" + C.moneyText(C.currencySymbol(it), sp.amount);
      hist.appendChild(el("p", "small",
        fmtDate(sp.ts) + " · " + label + (sp.note ? " · " + sp.note : "")));
    }
    $app.appendChild(hist);
  }
}

function spendDialog(it, isBalance) {
  const back = el("div", "modal-back");
  const modal = el("div", "modal");
  modal.appendChild(el("h2", null,
    (isBalance ? "Current amount" : "Spend") +
    " — " + C.itemTitle(it)));
  const bal = C.balanceText(it);
  if (bal) modal.appendChild(el("p", "muted", "Balance now: " + bal));
  modal.appendChild(el("label", null,
    isBalance ? "Amount now (" + C.currencySymbol(it) + ")"
              : "Amount spent (" + C.currencySymbol(it) + ")"));
  const amt = el("input");
  amt.type = "number"; amt.step = "0.01"; amt.min = "0";
  amt.inputMode = "decimal";
  modal.appendChild(amt);
  modal.appendChild(el("label", null, "Note (optional)"));
  const note = el("input");
  note.type = "text";
  modal.appendChild(note);
  const err = el("p", "err", "");
  modal.appendChild(err);
  modal.appendChild(btn("Save", "primary", () => {
    const v = C.parseMoney(amt.value);
    if (isNaN(v) || (!isBalance && v <= 0)) {
      err.textContent = "Enter a valid amount";
      return;
    }
    if (isBalance) {
      const sp = C.applyCurrentBalance(it, v, note.value, Date.now());
      if (!sp) { err.textContent = "Balance unchanged"; return; }
    } else {
      it.spends.push({ id: C.uuid(), ts: Date.now(), amount: v,
        note: note.value.trim(), kind: "spend", balanceAfter: NaN });
    }
    it.updatedAt = Date.now();
    C.applyAutoLock(state.data.items, state.data.autoLock, Date.now());
    markDirty();
    closeDialog();
    render();
    const b = C.balance(it);
    if (!isNaN(b) && b <= 0.005 && !it.used) {
      if (confirm("Balance is zero. Move to recycle bin?")) {
        const prev = itemStateSnap(it);
        it.deleted = true; it.deletedAt = Date.now();
        it.updatedAt = Date.now();
        logAction("deleted", it);
        markDirty();
        view = { name: "home" };
        render();
        showUndo("Moved to recycle bin",
          () => undoToState(it, prev, "restored"));
      }
    }
  }));
  let unregister = () => {};
  const closeDialog = () => { unregister(); back.remove(); };
  unregister = registerModal(closeDialog);
  modal.appendChild(btn("Cancel", "", closeDialog));
  back.appendChild(modal);
  $modal.appendChild(back);
  amt.focus();
}

let wakeLock = null;
async function renderBarcodeScreen() {
  const it = getItem(view.itemId);
  if (!it) { view = { name: "home" }; return render(); }
  $app.appendChild(topbar(C.itemTitle(it), view.back));
  const screen = el("div", "barcode-screen");
  try {
    screen.appendChild(zoomWrap(barcodeCanvasFor(it), "full-zoom"));
  } catch (e) {
    screen.appendChild(el("p", null,
      (it.barcodeFormat || "Barcode") +
      " cannot be re-rendered in this PWA — use the original image."));
    if (it.imageB64) {
      screen.appendChild(btn("Show original", "blue", () => {
        view = { name: "original", itemId: it.id, back: { ...view } };
        render();
      }));
    }
  }
  screen.appendChild(el("div", "barcode-value", it.barcodeValue));
  if (it.pin) screen.appendChild(el("div", "barcode-value", "PIN " + it.pin));
  $app.appendChild(screen);
  $app.appendChild(el("p", "small muted",
    "Turn screen brightness up at the till."));
  try {
    if (navigator.wakeLock) wakeLock = await navigator.wakeLock.request("screen");
  } catch (e) { /* wake lock optional */ }
}
function renderOriginal() {
  const it = getItem(view.itemId);
  if (!it) { view = { name: "home" }; return render(); }
  $app.appendChild(topbar("Original image", view.back));
  if (it.imageB64) {
    const img = el("img", "original-img");
    img.src = "data:image/jpeg;base64," + it.imageB64;
    if (it.imageRotation) {
      img.style.transform = "rotate(" + it.imageRotation + "deg)";
    }
    const wrap = zoomWrap(img, "original-zoom");
    $app.appendChild(wrap);
  } else {
    $app.appendChild(el("p", "muted",
      "Original image not downloaded yet — sync to fetch it."));
  }
}

function renderSettings() {
  const s = state.sync;
  $app.appendChild(topbar("Settings", { name: "home" }));
  const pane = el("div", "pane");
  const kv = (k, v) => {
    const row = el("div", "kv");
    row.appendChild(el("span", "k", k));
    row.appendChild(el("span", "v", v || "—"));
    pane.appendChild(row);
  };
  kv("App version", APP_VERSION + " (int " + APP_VERSION_INT +
    ", build " + BUILD_HASH + ", member, testing)");
  const pinRow = el("div", "kv");
  pinRow.appendChild(el("span", "k", "Pinned admin key"));
  const pinVal = el("span", "v",
    state.pinnedKey ? "…" : "Not pinned yet");
  pinRow.appendChild(pinVal);
  pane.appendChild(pinRow);
  if (state.pinnedKey) {
    C.keyFingerprint(pinnedRaw()).then((fp) => {
      pinVal.textContent = fp.words + " (" + fp.hash + ")" +
        (state.pinnedKey.pinnedAt
          ? " · pinned " + fmtDate(state.pinnedKey.pinnedAt) : "");
    }).catch(() => { pinVal.textContent = "Pinned (unreadable)"; });
  }
  kv("Crypto suite", C.SUPPORTED_SUITES[0] + " · " + C.ALG_AEAD);
  kv("Device", s.deviceName);
  kv("Group", s.groupName);
  kv("Role", s.isAdmin ? "Admin (managed on Android)" : "Member");
  kv("Relay", C.activeRelayUrl(s));
  if (s.backupRelayUrl) {
    kv("Backup relay", s.backupRelayUrl +
      (s.activeRelay === "backup" ? " (active)" : ""));
  }
  kv("Last sync", s.lastSyncAt
    ? new Date(s.lastSyncAt).toLocaleString() : "never");
  kv("Status", s.lastStatus);
  const al = state.data.autoLock;
  kv("Auto-lock", C.autoLockEnabled(al)
    ? "Codes over " + C.moneyText(C.CURRENCY_SYMBOL[al.currency], al.amount) +
      " lock automatically"
    : "Off");
  kv("Wallet PIN", state.data.pinVerifier
    ? "Set by admin" : "Not set yet");
  $app.appendChild(pane);

  $app.appendChild(btn(syncing ? "Syncing…" : "Sync now", "primary",
    () => syncNow(true)));

  const members = el("div", "pane");
  members.appendChild(el("h2", null, "Group devices"));
  for (const m of s.members) {
    members.appendChild(el("p", "small",
      (m.admin ? "👑 " : "") + m.name +
      (m.deviceId === s.deviceId ? " (this phone)" : "") +
      (m.lastSeen ? " · seen " + fmtDate(m.lastSeen) : "")));
  }
  $app.appendChild(members);

  const lockPane = el("div", "pane");
  lockPane.appendChild(el("h2", null, "Auto-lock this app"));
  const sel = el("select");
  for (const [v, label] of [[1, "1 minute"], [5, "5 minutes"],
      [15, "15 minutes"], [30, "30 minutes"], [0, "Never"]]) {
    const o = el("option", null, label);
    o.value = v;
    if (state.settings.autoLockMinutes === v) o.selected = true;
    sel.appendChild(o);
  }
  sel.onchange = () => {
    state.settings.autoLockMinutes = parseInt(sel.value, 10);
    save();
  };
  lockPane.appendChild(sel);
  lockPane.appendChild(el("p", "small muted",
    "The app also locks whenever it leaves the screen."));
  $app.appendChild(lockPane);

  if (swWarning) $app.appendChild(swWarningPane());
  const upd = el("div", "pane");
  upd.appendChild(el("h2", null, "App update"));
  upd.appendChild(el("p", "small muted",
    "Only updates signed by the pinned admin key can " +
    "install. Nothing installs silently: the signed " +
    "manifest and every file are verified first, then " +
    "you tap Install. Installed: " + APP_VERSION +
    " (build " + BUILD_HASH + ")."));
  const updStatus = el("p", "small",
    state.settings.updateStatus || "Not checked yet.");
  upd.appendChild(updStatus);
  if (updateRefusal) upd.appendChild(el("p", "err", updateRefusal));
  if (!state.pinnedKey) {
    upd.appendChild(btn("Pin admin key first", "primary", () => {
      view = { name: "pin", existing: C.inGroup(state.sync) };
      render();
    }));
  } else if (pendingUpdate) {
    const m = pendingUpdate.manifest;
    upd.appendChild(el("p", null,
      "Signed update " + m.versionName + " verified ✓"));
    upd.appendChild(el("p", "small muted",
      "Manifest " + C.manifestHashWords(pendingUpdate.manifestSha256) +
      " (" + pendingUpdate.manifestSha256.substring(0, 12) + ")" +
      " · signed by pinned key " + pendingUpdate.keyHash));
    upd.appendChild(btn("Install update " + m.versionName, "primary",
      () => installPendingUpdate(updStatus)));
    upd.appendChild(btn("Not now", "", async () => {
      await caches.delete(pendingUpdate.stagedCache).catch(() => {});
      pendingUpdate = null;
      state.settings.updateStatus =
        "Update " + m.versionName + " verified, not installed.";
      save();
      render();
    }));
  } else {
    const checkBtn = btn(updateChecking ? "Checking…" :
      "Check for update", "blue",
      () => checkForUpdate(updStatus, checkBtn));
    checkBtn.disabled = updateChecking;
    upd.appendChild(checkBtn);
  }
  $app.appendChild(upd);

  // Key rotation: only a statement signed by the pinned
  // (old) key can move the pin to a new key.
  if (state.pinnedKey) {
    const rot = el("div", "pane");
    rot.appendChild(el("h2", null, "Admin key rotation"));
    rot.appendChild(el("p", "small muted",
      "If the admin replaces their signing key, import " +
      "the signed rotation file here. It must be signed " +
      "by the currently pinned key; check the new " +
      "fingerprint words with the admin before confirming."));
    const rotText = el("textarea");
    rotText.rows = 3;
    rotText.placeholder = "Paste rotation.json contents here";
    rot.appendChild(rotText);
    const rotFile = el("input");
    rotFile.type = "file";
    rotFile.accept = ".json,application/json";
    rotFile.onchange = async () => {
      const f = rotFile.files && rotFile.files[0];
      if (f) rotText.value = await f.text();
    };
    rot.appendChild(rotFile);
    const rotErr = el("p", "err", "");
    const rotResult = el("div");
    rot.appendChild(btn("Check rotation", "blue", async () => {
      rotErr.textContent = "";
      rotResult.innerHTML = "";
      let obj;
      try { obj = JSON.parse(rotText.value); }
      catch (e) { rotErr.textContent = "That is not valid JSON"; return; }
      const r = await C.verifyRotation(pinnedRaw(), obj);
      if (!r.ok) {
        rotErr.textContent = "Rotation refused: " + r.reason;
        return;
      }
      const fp = await C.keyFingerprint(r.newRaw65);
      rotResult.appendChild(el("p", "small muted",
        "New admin key fingerprint — compare with the admin phone:"));
      rotResult.appendChild(el("div", "fpwords", fp.words));
      rotResult.appendChild(el("p", "small muted",
        "New key hash " + fp.hash +
        ". The old pinned key will stop being trusted."));
      rotResult.appendChild(btn("Words match — use new key", "primary",
        async () => {
          state.pinnedKey = C.pinnedKeyRecord(r.newCode, Date.now());
          pendingUpdate = null;
          updateRefusal = "";
          state.settings.updateStatus =
            "Admin key rotated — check for update again.";
          await saveNow();
          toast("Admin key rotated");
          render();
        }));
    }));
    rot.appendChild(rotErr);
    rot.appendChild(rotResult);
    $app.appendChild(rot);
  }

  $app.appendChild(btn("Lock now", "", () => { saveNow(); lock(); }));
  if (C.inGroup(s)) {
    $app.appendChild(btn("Leave group", "danger", async () => {
      if (!confirm("Leave this group? Codes stay on this phone, " +
          "but sync stops and the group key is forgotten. " +
          "The pinned admin key stays pinned.")) return;
      const keep = { deviceId: s.deviceId, deviceName: s.deviceName,
        devicePubB64: s.devicePubB64, devicePrivJwk: s.devicePrivJwk };
      state.sync = Object.assign(C.newSyncState(), keep);
      await saveNow();
      view = { name: "join" };
      render();
    }));
  }
  $app.appendChild(btn("Erase this phone's wallet", "danger", async () => {
    if (!confirm("Erase the encrypted wallet on this phone? " +
        "Group codes remain on other phones. This also " +
        "removes the pinned admin key and the cached app: " +
        "you will need to set a passphrase, re-pin the " +
        "admin key and rejoin the group. This full reset " +
        "is the only way to change the pinned key without " +
        "a signed rotation.")) return;
    await kvDel("vault");
    await kvDel("meta");
    try {
      const keys = await caches.keys();
      await Promise.all(keys.filter((k) => k.startsWith("bw-"))
        .map((k) => caches.delete(k)));
      const reg = await navigator.serviceWorker.getRegistration();
      if (reg) await reg.unregister();
    } catch (e) { /* reset continues regardless */ }
    lock();
    toast("Wallet erased — close and reopen the app", 6000);
  }));
}

// ---------- admin-signed updates ----------
// Check: fetch version.json + release-manifest.json +
// release-signature.json (cache-busted, network only),
// verify the signature under the pinned key, refuse
// downgrades, fetch every manifest file and verify
// size+SHA-256, then stage the verified bytes in a new
// cache. Install: the current (trusted) service worker
// re-hashes the staged cache and adopts it as the shell;
// the page reloads onto verified bytes. The service
// worker script itself never changes in a signed update:
// if the signed sw.js differs from the running one, the
// update is refused here (reinstall ceremony, README).
function swWarningPane() {
  const pane = el("div", "pane");
  pane.appendChild(el("p", "warn",
    "⚠ The host is offering a different service worker. " +
    "It has NOT been activated. Signed updates never " +
    "change the service worker — if the admin says a " +
    "service-worker change is genuine, reinstall the app " +
    "from the admin's instructions. Otherwise ignore this " +
    "and tell the admin."));
  return pane;
}
function postToSw(message) {
  return new Promise((resolve, reject) => {
    const controller = navigator.serviceWorker.controller;
    if (!controller) {
      reject(new Error("service worker not in control — " +
        "close and reopen the app, then try again"));
      return;
    }
    const channel = new MessageChannel();
    const timer = setTimeout(
      () => reject(new Error("service worker did not reply")), 20000);
    channel.port1.onmessage = (e) => {
      clearTimeout(timer);
      resolve(e.data);
    };
    controller.postMessage(message, [channel.port2]);
  });
}
async function fetchUpdateFile(path) {
  const bust = "bwcb=" + Date.now() + "-" +
    Math.random().toString(36).slice(2);
  const resp = await fetch(path + "?" + bust, { cache: "no-store" });
  if (!resp.ok) throw new Error(path + " HTTP " + resp.status);
  return new Uint8Array(await resp.arrayBuffer());
}
function mimeFor(path) {
  if (path.endsWith(".html")) return "text/html; charset=utf-8";
  if (path.endsWith(".js")) return "text/javascript; charset=utf-8";
  if (path.endsWith(".css")) return "text/css; charset=utf-8";
  if (path.endsWith(".json")) return "application/json";
  if (path.endsWith(".webmanifest")) return "application/manifest+json";
  if (path.endsWith(".svg")) return "image/svg+xml";
  if (path.endsWith(".png")) return "image/png";
  return "application/octet-stream";
}
function setUpdateStatus(text, statusEl) {
  state.settings.updateStatus = text;
  save();
  if (statusEl && statusEl.isConnected) statusEl.textContent = text;
}
async function checkForUpdate(statusEl, checkBtn) {
  if (updateChecking) return;
  updateChecking = true;
  updateRefusal = "";
  pendingUpdate = null;
  if (checkBtn && checkBtn.isConnected) {
    checkBtn.disabled = true;
    checkBtn.textContent = "Checking…";
  }
  const refuse = (reason) => {
    updateRefusal = "Update refused: " + reason +
      ". Version " + APP_VERSION + " keeps running.";
    setUpdateStatus("Checked " +
      new Date().toLocaleTimeString() + " — refused.", statusEl);
  };
  try {
    const raw = pinnedRaw();
    if (!raw) { refuse("no pinned admin key"); return; }
    setUpdateStatus("Checking for a signed update…", statusEl);
    const versionBytes = await fetchUpdateFile("version.json");
    let hostVersion;
    try { hostVersion = JSON.parse(new TextDecoder().decode(versionBytes)); }
    catch (e) { refuse("host version.json is not valid JSON"); return; }
    const manifestBytes = await fetchUpdateFile("release-manifest.json");
    const signatureBytes = await fetchUpdateFile("release-signature.json");
    let signatureObj;
    try {
      signatureObj = JSON.parse(new TextDecoder().decode(signatureBytes));
    } catch (e) { refuse("update is unsigned (bad signature file)"); return; }
    const sig = await C.verifyReleaseSignature(
      raw, manifestBytes, signatureObj);
    if (!sig.ok) { refuse(sig.reason); return; }
    const manifest = sig.manifest;
    if (hostVersion.versionInt !== manifest.version ||
        hostVersion.version !== manifest.versionName) {
      refuse("host version.json does not match the signed manifest");
      return;
    }
    try { C.requireSuite(hostVersion.suite, "release"); }
    catch (e) { refuse(e.message); return; }
    // Downgrade / already-current check before downloading
    // (updateDecision re-checks this with the file results).
    if (manifest.version === APP_VERSION_INT) {
      setUpdateStatus("Already on the latest signed version " +
        APP_VERSION + " (checked " +
        new Date().toLocaleTimeString() + ").", statusEl);
      return;
    }
    if (manifest.version < APP_VERSION_INT) {
      refuse("refusing downgrade to version " +
        manifest.versionName + " (installed is newer)");
      return;
    }
    // Fetch + verify every file in the signed manifest.
    const fetched = new Map();
    const results = [];
    for (const entry of manifest.files) {
      setUpdateStatus("Verifying " + entry.path + "…", statusEl);
      let bytes;
      try { bytes = await fetchUpdateFile(entry.path); }
      catch (e) { refuse("could not download " + entry.path +
        " (" + e.message + ")"); return; }
      fetched.set(entry.path, bytes);
      results.push(await C.verifyFileBytes(entry, bytes));
    }
    const decision = C.updateDecision(APP_VERSION_INT, manifest,
      { signature: sig, files: results });
    if (!decision.accept) { refuse(decision.reason); return; }
    // The signed version.json inside the update must agree.
    try {
      const inner = JSON.parse(new TextDecoder().decode(
        fetched.get("version.json")));
      if (inner.versionInt !== manifest.version ||
          inner.version !== manifest.versionName) {
        refuse("signed version.json does not match the manifest");
        return;
      }
      C.requireSuite(inner.suite, "release");
    } catch (e) {
      if (updateRefusal) return;
      refuse(e.unsupportedAlgorithm ? e.message
        : "signed version.json is not valid JSON");
      return;
    }
    // Signed updates never change the service worker: the
    // signed sw.js must be byte-identical to the running
    // one (served from the adopted cache, not the network).
    const signedSw = manifest.files.find((f) => f.path === "sw.js");
    let currentSwHash = "";
    try {
      const resp = await fetch("sw.js", { cache: "no-store" });
      currentSwHash = await C.sha256Hex(
        new Uint8Array(await resp.arrayBuffer()));
    } catch (e) { /* treated as mismatch below */ }
    if (!signedSw || currentSwHash !== signedSw.sha256) {
      refuse("this update changes the service worker itself, " +
        "so it cannot install in-app — ask the admin about " +
        "reinstalling the app");
      return;
    }
    // Stage verified bytes in a fresh cache for adoption.
    const reg = await navigator.serviceWorker.getRegistration();
    if (!reg || !navigator.serviceWorker.controller) {
      refuse("service worker not in control — close and " +
        "reopen the app, then check again");
      return;
    }
    const stagedCache = "bw-verified-" + manifest.version + "-" +
      sig.manifestSha256.substring(0, 12);
    await caches.delete(stagedCache).catch(() => {});
    const cache = await caches.open(stagedCache);
    for (const entry of manifest.files) {
      await cache.put(new URL(entry.path, reg.scope).href,
        new Response(fetched.get(entry.path), {
          headers: { "Content-Type": mimeFor(entry.path),
            "Cache-Control": "no-store" },
        }));
    }
    // Provenance copies (not served as shell; audit only).
    await cache.put(new URL("release-manifest.json", reg.scope).href,
      new Response(manifestBytes,
        { headers: { "Content-Type": "application/json" } }));
    await cache.put(new URL("release-signature.json", reg.scope).href,
      new Response(signatureBytes,
        { headers: { "Content-Type": "application/json" } }));
    await cache.put(new URL("bw-update-meta.json", reg.scope).href,
      new Response(JSON.stringify({
        version: manifest.version,
        versionName: manifest.versionName,
        manifestSha256: sig.manifestSha256,
        keyFingerprint: signatureObj.keyFingerprint,
        hashAlg: manifest.hashAlg || C.ALG_HASH,
        sigAlg: manifest.sigAlg || C.ALG_SIGNING,
        suite: manifest.suite == null ? 1 : manifest.suite,
        stagedAt: Date.now(),
      }), { headers: { "Content-Type": "application/json" } }));
    pendingUpdate = { manifest,
      manifestSha256: sig.manifestSha256,
      keyHash: signatureObj.keyFingerprint, stagedCache };
    setUpdateStatus("Signed update " + manifest.versionName +
      " verified — tap Install update.", statusEl);
    toast("Signed update " + manifest.versionName + " verified");
  } catch (e) {
    refuse(e.message);
  } finally {
    updateChecking = false;
    if (view.name === "settings" || view.name === "home") render();
  }
}
async function installPendingUpdate(statusEl) {
  if (!pendingUpdate) return;
  const m = pendingUpdate.manifest;
  try {
    setUpdateStatus("Installing signed update " +
      m.versionName + "…", statusEl);
    adoptRequested = true;
    const reply = await postToSw({ type: "BW_ADOPT",
      cacheName: pendingUpdate.stagedCache,
      manifestSha256: pendingUpdate.manifestSha256,
      version: m.version, versionName: m.versionName,
      files: m.files });
    if (!reply || !reply.ok) {
      adoptRequested = false;
      updateRefusal = "Install refused: " +
        ((reply && reply.reason) || "service worker refused") +
        ". Version " + APP_VERSION + " keeps running.";
      setUpdateStatus("Install refused.", statusEl);
      render();
      return;
    }
    state.settings.updateStatus = "Installed signed update " +
      m.versionName + " — reloading.";
    await saveNow();
    location.reload();
  } catch (e) {
    adoptRequested = false;
    updateRefusal = "Install failed: " + e.message +
      ". Version " + APP_VERSION + " keeps running.";
    render();
  }
}

// ---------- service worker registration ----------
// The worker is a stable loader (see sw.js). A waiting
// worker means the host changed sw.js: never activate it
// from the app — warn instead. Reload only after our own
// verified adoption.
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("sw.js",
    { updateViaCache: "none" }).then((reg) => {
    const noteWaiting = () => {
      if (reg.waiting && navigator.serviceWorker.controller &&
          !swWarning) {
        swWarning = true;
        if (state) render();
      }
    };
    noteWaiting();
    reg.addEventListener("updatefound", () => {
      const nw = reg.installing;
      if (!nw) return;
      nw.addEventListener("statechange", () => {
        if (nw.state === "installed") noteWaiting();
      });
    });
  }).catch(() => { /* offline shell optional */ });
  let refreshing = false;
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (!adoptRequested || refreshing) return;
    refreshing = true;
    location.reload();
  });
}

render();
