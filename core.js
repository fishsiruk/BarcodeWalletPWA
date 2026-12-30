// Barcode Wallet PWA core: protocol-compatible with the
// Android app (SyncCrypto / SyncEngine / SyncMerge /
// PinLogic / SyncImages). Pure logic + WebCrypto; no DOM,
// no third-party code. Runs in the browser and in Node
// tests (globalThis.crypto.subtle).
//
// Wire compatibility notes (extracted from Android code):
// - seal = iv(12) || AES-256-GCM ciphertext||tag, AAD per use
// - mailbox/token = HMAC-SHA256(groupKey, "bw-mailbox-v1|"+
//   groupId)[0..16) / "bw-token-v1|"+groupId, base64url
// - join wrap: ECDH P-256 -> HKDF-SHA256(salt=joiner X509
//   pub bytes, info "bw-wrap-v1") -> AES-GCM AAD "bw-wrap-v1"
// - snapshot AAD "bw-snap-v1|groupId|epoch|deviceId|seq"
// - admin slot AAD "bw-admin-v1|groupId", announcement
//   canonical "bw-admin-v1|kind|groupId|epoch|from|to|
//   toName|toPub|adminSeq|recoverySeq|ts|nonce[|relay:..]
//   [|primary:..|backup:..|active:..]", ECDSA P-256
//   SHA-256, signature base64url DER (Java) <-> raw (WebCrypto)
// - image blob id HMAC "bw-img-v1|groupId|epoch|sha256",
//   chunk AAD "bw-img-v1|groupId|epoch|blobId|i/n|sha|size"
// - PIN verifier PBKDF2-HMAC-SHA256, admin-snapshot authority
// - autoLock config {amount,currency,updatedAt,setBy},
//   same admin authority as the PIN verifier (v0.31)
// - crypto-agility (PWA v0.3 / Android v0.33): explicit
//   algorithm IDs + crypto-suite negotiation, registry
//   below. Pre-v0.3 data without IDs means suite 1;
//   unknown IDs are rejected with an "update the app"
//   message, never a silent fallback. Sealed relay blobs
//   (snapshot, image chunk, admin slot, failover note)
//   carry a "BWALG1\n<alg-id>\n" envelope header before
//   the iv||ciphertext; legacy blobs have no header.

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------- crypto-agility registry (v0.3) ----------
// Shared spec with Android v0.33 — IDs must match byte
// for byte. Suite 1 is the current (only implemented)
// suite. Suite 2 is RESERVED for a future post-quantum
// hybrid; the reserved IDs below are NOT implemented:
// nothing here negotiates, writes or accepts them, they
// exist so a future migration has names ready and so
// data naming them is rejected clearly today.
export const ALG_AEAD = "AES-256-GCM";
export const ALG_KDF = "PBKDF2-HMAC-SHA256";
export const ALG_WRAP = "ECDH-P256+HKDF-SHA256+AES-256-GCM";
export const ALG_SIGNING = "ECDSA-P256-SHA256";
export const ALG_HASH = "SHA-256";
export const ALG_HKDF = "HKDF-SHA256";
export const ALG_HMAC = "HMAC-SHA256";
export const RESERVED_ALGORITHMS = [
  "ML-KEM-768+ECDH-P256+HKDF-SHA256+AES-256-GCM",
  "ML-DSA-65", "ChaCha20-Poly1305", "AES-256-GCM-SIV"];
export const CRYPTO_SUITES = {
  1: { suite: 1, aead: ALG_AEAD, kdf: ALG_KDF, wrap: ALG_WRAP,
    signing: ALG_SIGNING, hash: ALG_HASH, hkdf: ALG_HKDF,
    mac: ALG_HMAC },
  // Reserved, not implemented (post-quantum hybrid).
  2: { suite: 2, reserved: true,
    wrap: "ML-KEM-768+ECDH-P256+HKDF-SHA256+AES-256-GCM",
    signing: "ML-DSA-65" },
};
export const SUPPORTED_SUITES = [1];
export class UnsupportedAlgorithmError extends Error {
  constructor(message) {
    super(message);
    this.name = "UnsupportedAlgorithmError";
    this.unsupportedAlgorithm = true;
  }
}
export function unsupportedAlgorithm(what, value) {
  return new UnsupportedAlgorithmError(
    "Unsupported algorithm \"" + value + "\" for " + what +
    " — update the app to a version that supports it");
}
// Missing ID = pre-v0.3 legacy data = current algorithm.
// Present but different = reject, never fall back.
export function requireAlg(value, expected, what) {
  if (value == null || value === "") return expected;
  if (value !== expected) throw unsupportedAlgorithm(what, value);
  return value;
}
export function requireSuite(value, what) {
  if (value == null || value === "") return 1;
  if (!Number.isInteger(value) ||
      !SUPPORTED_SUITES.includes(value)) {
    throw new UnsupportedAlgorithmError(
      "Unsupported crypto suite " + value + " for " + what +
      " — update the app to a version that supports it");
  }
  return value;
}
// Admin-side selection: highest suite both sides support.
// A legacy join request (no advertisement) means [1].
export function negotiateSuite(advertised,
    supported = SUPPORTED_SUITES) {
  const adv = (Array.isArray(advertised) && advertised.length
    ? advertised : [1]).map(Number);
  const common = supported.filter((x) => adv.includes(x));
  if (!common.length) {
    throw new UnsupportedAlgorithmError(
      "No common crypto suite (joiner offered " +
      (adv.join(", ") || "none") + ", this app supports " +
      supported.join(", ") +
      ") — update the app on both phones");
  }
  return Math.max(...common);
}

// ---------- encoding ----------
export function b64url(bytes) {
  let s = "";
  const b = new Uint8Array(bytes);
  for (let i = 0; i < b.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  }
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function unb64url(s) {
  s = String(s).trim().replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export function b64std(bytes) {
  let s = "";
  const b = new Uint8Array(bytes);
  for (let i = 0; i < b.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  }
  return btoa(s);
}
export function unb64std(s) {
  if (!s) return null;
  try {
    const bin = atob(String(s).replace(/\s/g, ""));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch (e) {
    try { return unb64url(s); } catch (e2) { return null; }
  }
}
export function randomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}
export function uuid() {
  return globalThis.crypto.randomUUID
    ? globalThis.crypto.randomUUID()
    : "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
        const r = (Math.random() * 16) | 0;
        return (c === "x" ? r : (r & 0x3) | 0x8).toString(16);
      });
}
export async function sha256Hex(bytes) {
  const h = new Uint8Array(await subtle.digest("SHA-256", bytes));
  return [...h].map((x) => x.toString(16).padStart(2, "0")).join("");
}
function concat(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

// ---------- AES-256-GCM seal/open ----------
async function aesKey(raw) {
  return subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
export async function seal(keyRaw, plain, aad) {
  const iv = randomBytes(12);
  const ct = new Uint8Array(await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad ? enc.encode(aad) : undefined },
    await aesKey(keyRaw), plain));
  return concat(iv, ct);
}
export async function open(keyRaw, sealed, aad) {
  if (!sealed || sealed.length <= 12) throw new Error("blob too short");
  const iv = sealed.subarray(0, 12);
  const ct = sealed.subarray(12);
  const pt = await subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad ? enc.encode(aad) : undefined },
    await aesKey(keyRaw), ct);
  return new Uint8Array(pt);
}

// Sealed-blob envelope: "BWALG1\n" + alg-id + "\n" +
// seal() bytes. Lets a reader reject an unknown AEAD
// before attempting decryption. Legacy blobs (no
// header) are suite-1 AES-256-GCM. A legacy IV starting
// with the 7-byte magic is a ~2^-56 coincidence and the
// alg-id line would still have to parse.
const ENVELOPE_MAGIC = enc.encode("BWALG1\n");
export function sealedEnvelopeHeader(alg) {
  requireAlg(alg || ALG_AEAD, ALG_AEAD, "sealed blob");
  return concat(ENVELOPE_MAGIC, enc.encode((alg || ALG_AEAD) + "\n"));
}
export function envelopeAlg(blob) {
  if (!blob || blob.length <= ENVELOPE_MAGIC.length) return null;
  for (let i = 0; i < ENVELOPE_MAGIC.length; i++) {
    if (blob[i] !== ENVELOPE_MAGIC[i]) return null;
  }
  const limit = Math.min(blob.length, ENVELOPE_MAGIC.length + 129);
  for (let i = ENVELOPE_MAGIC.length; i < limit; i++) {
    if (blob[i] === 0x0a) {
      return { alg: dec.decode(
          blob.subarray(ENVELOPE_MAGIC.length, i)),
        sealed: blob.subarray(i + 1) };
    }
  }
  throw new UnsupportedAlgorithmError(
    "Sealed blob algorithm header is corrupt — update the app");
}
export async function sealEnvelope(keyRaw, plain, aad, alg) {
  return concat(sealedEnvelopeHeader(alg),
    await seal(keyRaw, plain, aad));
}
export async function openEnvelope(keyRaw, blob, aad, what) {
  const e = envelopeAlg(blob);
  if (!e) return open(keyRaw, blob, aad);
  requireAlg(e.alg, ALG_AEAD, what || "sealed blob");
  return open(keyRaw, e.sealed, aad);
}

// ---------- HMAC / HKDF ----------
export async function hmac(keyRaw, msgBytes) {
  const k = await subtle.importKey("raw", keyRaw,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, msgBytes));
}
export async function hkdf(ikm, salt, info, len) {
  const prk = await hmac(salt && salt.length ? salt : new Uint8Array(32), ikm);
  const okm = new Uint8Array(len);
  let t = new Uint8Array(0);
  let done = 0, counter = 1;
  while (done < len) {
    t = await hmac(prk, concat(t, enc.encode(info), new Uint8Array([counter++])));
    const take = Math.min(t.length, len - done);
    okm.set(t.subarray(0, take), done);
    done += take;
  }
  return okm;
}
export async function mailboxId(groupKey, groupId) {
  const h = await hmac(groupKey, enc.encode("bw-mailbox-v1|" + groupId));
  return b64url(h.subarray(0, 16));
}
export async function relayToken(groupKey, groupId) {
  return b64url(await hmac(groupKey, enc.encode("bw-token-v1|" + groupId)));
}

// ---------- EC P-256 identity ----------
// Public key wire form is X509 SPKI base64url (91 bytes:
// 26-byte fixed header + 65-byte uncompressed point), same
// as Android. Private key stored as JWK inside the
// encrypted vault (Android stores PKCS8; the PWA never
// needs to export PKCS8 — only join unwrap + failover
// note signing, both local).
const X509_HEADER = new Uint8Array([
  0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,
  0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,
  0x42,0x00]);
export function pubRawFromB64(pubB64) {
  const x = unb64url(pubB64);
  if (x.length !== 91 || x[26] !== 0x04) throw new Error("unexpected public key format");
  return x.subarray(26, 91);
}
export function pubB64FromRaw(raw) {
  if (!raw || raw.length !== 65 || raw[0] !== 0x04) throw new Error("unexpected raw public key");
  return b64url(concat(X509_HEADER, raw));
}
async function importPubRaw(raw, usages) {
  return subtle.importKey("raw", raw,
    { name: usages.includes("verify") ? "ECDSA" : "ECDH", namedCurve: "P-256" },
    true, usages);
}
export async function newDeviceIdentity() {
  const kp = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const rawPub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  const jwk = await subtle.exportKey("jwk", kp.privateKey);
  return { pubB64: pubB64FromRaw(rawPub), privJwk: jwk };
}
async function importPrivJwk(jwk, usages) {
  // Same P-256 key serves ECDH (join) and ECDSA
  // (failover notes); JWK key_ops from generation would
  // block the other use, so strip it on import.
  const clean = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d };
  return subtle.importKey("jwk", clean,
    { name: usages.includes("sign") ? "ECDSA" : "ECDH", namedCurve: "P-256" },
    false, usages);
}
async function ecdhSecret(privJwk, peerRawPub) {
  const priv = await importPrivJwk(privJwk, ["deriveBits"]);
  const pub = await importPubRaw(peerRawPub, []);
  const bits = await subtle.deriveBits(
    { name: "ECDH", public: pub }, priv, 256);
  return new Uint8Array(bits);
}
// Wrap/unwrap group bundle to/from a member (join +
// epoch rotation). The PWA is member-only and never
// wraps in the UI; the wrap helpers exist so tests and
// cross-platform vectors can construct exactly what the
// Android admin produces.
export async function wrapBytesForMember(joinerPubB64, plain, alg) {
  requireAlg(alg, ALG_WRAP, "join wrap");
  const kp = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const ephRaw = new Uint8Array(
    await subtle.exportKey("raw", kp.publicKey));
  const peer = await importPubRaw(pubRawFromB64(joinerPubB64), []);
  const secret = new Uint8Array(await subtle.deriveBits(
    { name: "ECDH", public: peer }, kp.privateKey, 256));
  const wrapKey = await hkdf(secret, unb64url(joinerPubB64),
    "bw-wrap-v1", 32);
  const sealed = await seal(wrapKey, plain, "bw-wrap-v1");
  return concat(ephRaw, sealed);
}
export async function wrapJsonForMember(joinerPubB64, bundle, suite) {
  const selected = requireSuite(suite, "join wrap");
  const inner = { ...bundle,
    crypto: { suite: selected, wrap: ALG_WRAP } };
  const wrapped = await wrapBytesForMember(joinerPubB64,
    enc.encode(JSON.stringify(inner)));
  return { eph: pubB64FromRaw(wrapped.subarray(0, 65)),
    sealed: b64url(wrapped.subarray(65)),
    alg: ALG_WRAP, suite: selected };
}
export async function unwrapBytesForMember(privJwk, myPubB64, wrapped, alg) {
  requireAlg(alg, ALG_WRAP, "join wrap");
  if (!wrapped || wrapped.length <= 65) throw new Error("wrapped bundle too short");
  const ephRaw = wrapped.subarray(0, 65);
  const sealed = wrapped.subarray(65);
  const secret = await ecdhSecret(privJwk, ephRaw);
  const wrapKey = await hkdf(secret, unb64url(myPubB64), "bw-wrap-v1", 32);
  return open(wrapKey, sealed, "bw-wrap-v1");
}
export async function unwrapJsonForMember(privJwk, myPubB64, wrappedObj) {
  if (!wrappedObj || typeof wrappedObj !== "object") {
    throw new Error("wrapped bundle invalid");
  }
  requireAlg(wrappedObj.alg, ALG_WRAP, "join wrap");
  const outerSuite = requireSuite(wrappedObj.suite, "join wrap");
  const ephRaw = pubRawFromB64(wrappedObj.eph);
  const secret = await ecdhSecret(privJwk, ephRaw);
  const wrapKey = await hkdf(secret, unb64url(myPubB64), "bw-wrap-v1", 32);
  const plain = await open(wrapKey, unb64url(wrappedObj.sealed), "bw-wrap-v1");
  const bundle = JSON.parse(dec.decode(plain));
  // The authenticated inner crypto block, when present,
  // must agree with the outer (unauthenticated) labels.
  if (bundle.crypto) {
    const innerSuite = requireSuite(bundle.crypto.suite, "join wrap");
    requireAlg(bundle.crypto.wrap, ALG_WRAP, "join wrap");
    if (wrappedObj.suite != null && innerSuite !== outerSuite) {
      throw new Error("join wrap suite mismatch");
    }
    bundle.suite = innerSuite;
  } else bundle.suite = outerSuite;
  bundle.wrapAlg = ALG_WRAP;
  return bundle;
}

// ---------- fingerprint words ----------
const WORDS = ["apple", "arrow", "atlas", "bamboo", "beacon", "birch", "bridge", "candle", "cedar", "cliff", "comet", "coral", "crane", "delta", "desert", "dolphin", "eagle", "ember", "falcon", "fern", "flint", "forest", "garnet", "glacier", "harbor", "hazel", "heron", "island", "ivory", "jasper", "juniper", "kettle", "lagoon", "larch", "lemon", "linden", "magnet", "maple", "marble", "meadow", "meteor", "mist", "mosaic", "nectar", "north", "oasis", "ocean", "olive", "onyx", "opal", "orchard", "otter", "pebble", "pine", "quartz", "quill", "rain", "raven", "reef", "ridge", "river", "saffron", "sage", "sapphire", "sierra", "silver", "solar", "sparrow", "stone", "summit", "tide", "timber", "topaz", "tulip", "valley", "velvet", "violet", "walnut", "willow", "winter", "zephyr", "zinc", "amber", "anchor", "aspen", "aurora", "basalt", "bay", "beech", "breeze", "brook", "canyon", "cinder", "citrus", "cobalt", "copper", "cypress", "dawn", "dune", "elm", "flame", "frost", "garden", "grove", "heath", "holly", "indigo", "iris", "jewel", "kelp", "kite", "lake", "laurel", "lilac", "lotus", "lunar", "mango", "marsh", "mesa", "mint", "mulberry", "myrrh", "night", "nutmeg", "oak", "orchid", "osprey", "palm", "pearl", "pepper", "petal", "plum", "pond", "poppy", "prairie", "primrose", "quarry", "quince", "reed", "robin", "rosewood", "rowan", "sable", "sand", "seal", "sequoia", "shore", "sleet", "sorrel", "spruce", "starling", "stream", "sycamore", "talc", "tamarind", "teak", "thistle", "thorn", "thyme", "tiger", "torrent", "tundra", "umber", "vale", "vanilla", "verbena", "vermilion", "vine", "viola", "vista", "vole", "walrus", "wave", "wheat", "whelk", "whisper", "wick", "wild", "wind", "wisteria", "wolf", "wood", "wren", "yarrow", "yellow", "yew", "yoke", "yonder", "yucca", "zeal", "zenith", "zeolite", "zest", "zinnia", "zircon", "zodiac", "zone", "zoom", "zebra", "zero", "zigzag", "zipper", "zither", "zombie", "zoology", "zucchini", "zurich", "zygote", "zymurgy", "zythum", "abalone", "abbey", "abbot", "abelia", "abide", "ablaze", "aboard", "abode", "abolish", "abound", "abrade", "abridge", "abroad", "abrupt", "absent", "absorb", "absurd", "abuse", "abut", "abyss", "acacia", "academy", "accede", "accent", "accept", "access", "accord", "accost", "accrue", "accuse", "acetic", "achieve", "acid", "acorn", "acquire", "acquit", "acre", "acrid", "acrylic", "action", "active", "actor", "actress", "actual", "acumen", "acute"];
export async function fingerprintWords(pubB64) {
  const h = new Uint8Array(await subtle.digest("SHA-256", unb64url(pubB64)));
  return [0, 1, 2, 3].map((i) => WORDS[h[i] & 0xff]).join(" ");
}

// ---------- ECDSA sign/verify (DER <-> raw) ----------
function derToRaw(der) {
  // SEQUENCE of two INTEGERs
  let p = 0;
  if (der[p++] !== 0x30) throw new Error("bad DER sig");
  let len = der[p++];
  if (len & 0x80) { const n = len & 0x7f; len = 0; while (n--) len = (len << 8) | der[p++]; }
  const readInt = () => {
    if (der[p++] !== 0x02) throw new Error("bad DER int");
    const l = der[p++];
    let v = der.subarray(p, p + l); p += l;
    while (v.length > 32 && v[0] === 0) v = v.subarray(1);
    const out = new Uint8Array(32);
    out.set(v, 32 - v.length);
    return out;
  };
  return concat(readInt(), readInt());
}
function rawToDer(raw) {
  const encInt = (v) => {
    let i = 0;
    while (i < v.length - 1 && v[i] === 0) i++;
    v = v.subarray(i);
    const pad = v[0] & 0x80 ? 1 : 0;
    const out = new Uint8Array(2 + pad + v.length);
    out[0] = 0x02; out[1] = pad + v.length;
    out.set(v, 2 + pad);
    return out;
  };
  const body = concat(encInt(raw.subarray(0, 32)), encInt(raw.subarray(32, 64)));
  return concat(new Uint8Array([0x30, body.length]), body);
}
export async function ecdsaSign(privJwk, message) {
  const priv = await importPrivJwk(privJwk, ["sign"]);
  const raw = new Uint8Array(await subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, priv, enc.encode(message)));
  return b64url(rawToDer(raw));
}
export async function ecdsaVerify(pubB64, message, sigB64) {
  try {
    const pub = await importPubRaw(pubRawFromB64(pubB64), ["verify"]);
    const raw = derToRaw(unb64url(sigB64));
    return await subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, pub, raw, enc.encode(message));
  } catch (e) { return false; }
}

// ---------- compact binary (QR payloads) ----------
export class Bin {
  constructor() { this.parts = []; }
  u8(v) { this.parts.push(new Uint8Array([v & 0xff])); return this; }
  bytes(b) { this.parts.push(new Uint8Array(b)); return this; }
  varint(v) {
    let x = BigInt(v);
    const out = [];
    while (true) {
      let b = Number(x & 0x7fn);
      x >>= 7n;
      if (x === 0n) { out.push(b); break; }
      out.push(b | 0x80);
    }
    this.parts.push(new Uint8Array(out));
    return this;
  }
  utf(s) {
    const b = enc.encode(s || "");
    if (b.length > 255) throw new Error("string too long for QR payload");
    this.parts.push(new Uint8Array([b.length]), b);
    return this;
  }
  uuid(s) {
    const hex = s.replace(/-/g, "");
    const b = new Uint8Array(16);
    for (let i = 0; i < 16; i++) b[i] = parseInt(hex.substr(i * 2, 2), 16);
    this.parts.push(b);
    return this;
  }
  done() { return concat(...this.parts); }
}
export class BinIn {
  constructor(b) { this.b = b; this.pos = 0; }
  u8() {
    if (this.pos >= this.b.length) throw new Error("QR payload truncated");
    return this.b[this.pos++];
  }
  bytes(n) {
    if (this.pos + n > this.b.length) throw new Error("QR payload truncated");
    const r = this.b.subarray(this.pos, this.pos + n);
    this.pos += n;
    return r;
  }
  varint() {
    let v = 0n, shift = 0n;
    while (true) {
      const x = this.u8();
      v |= BigInt(x & 0x7f) << shift;
      if ((x & 0x80) === 0) return Number(v);
      shift += 7n;
      if (shift > 63n) throw new Error("QR payload corrupt");
    }
  }
  utf() { return dec.decode(this.bytes(this.u8())); }
  uuid() {
    const b = this.bytes(16);
    const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
    return h.slice(0,8)+"-"+h.slice(8,12)+"-"+h.slice(12,16)+"-"+h.slice(16,20)+"-"+h.slice(20);
  }
}

// ---------- sync state (member subset) ----------
export function newSyncState() {
  return {
    enabled: false, groupId: "", groupName: "", epoch: 0,
    groupKeyB64: "", relayUrl: "", primaryRelayUrl: "",
    backupRelayUrl: "", activeRelay: "primary",
    primaryHealth: "", backupHealth: "", backupHealthAt: 0,
    backupTestedAt: 0, relayFailCount: 0, relayFirstFailAt: 0,
    lastFailoverAt: 0, lastCrossCheckAt: 0,
    failoverNotePending: false, isAdmin: false,
    deviceId: uuid(), deviceName: "", devicePubB64: "",
    devicePrivJwk: null, members: [], mySeq: 0, seenSeq: {},
    dirty: false, lastSyncAt: 0, lastStatus: "",
    adminDeviceId: "", adminSeq: 0, recoverySeq: 0,
    lastAdminChangeAt: 0, lastAdminAnnouncement: "",
    joinedAt: 0, cryptoSuite: 1,
  };
}
export function inGroup(s) { return !!s.groupId && !!s.groupKeyB64; }
export function groupKey(s) { return unb64url(s.groupKeyB64); }
export function memberById(s, id) {
  return s.members.find((m) => m.deviceId === id) || null;
}
export function ensureRelayConfig(s) {
  if (!s.primaryRelayUrl) s.primaryRelayUrl = s.relayUrl || "";
  if (s.activeRelay !== "backup") s.activeRelay = "primary";
  if (s.activeRelay === "backup" && !s.backupRelayUrl) s.activeRelay = "primary";
  const active = activeRelayUrl(s);
  if (active) s.relayUrl = active;
}
export function activeRelayUrl(s) {
  return s.activeRelay === "backup" && s.backupRelayUrl
    ? s.backupRelayUrl : s.primaryRelayUrl;
}
export function otherRelayUrl(s) {
  if (!s.backupRelayUrl) return "";
  return s.activeRelay === "backup" ? s.primaryRelayUrl : s.backupRelayUrl;
}
export function ensureAdminFields(s) {
  if (s.adminDeviceId && !memberById(s, s.adminDeviceId) && inGroup(s)) {
    let derived = "";
    for (const m of s.members) if (m.admin) { derived = m.deviceId; break; }
    if (!derived && s.members.length === 1 &&
        s.members[0].deviceId === s.deviceId) derived = s.deviceId;
    if (derived) s.adminDeviceId = derived;
  }
  if (!s.adminDeviceId) {
    for (const m of s.members) if (m.admin) { s.adminDeviceId = m.deviceId; break; }
    if (!s.adminDeviceId && s.isAdmin) s.adminDeviceId = s.deviceId;
  }
  if (s.adminDeviceId) {
    s.isAdmin = s.adminDeviceId === s.deviceId;
    for (const m of s.members) m.admin = m.deviceId === s.adminDeviceId;
  }
}
export function normalizeRelayUrl(u) {
  u = String(u || "").trim();
  while (u.endsWith("/")) u = u.slice(0, -1);
  if (!u || u.length > 200 || u.includes(" ")) throw new Error("Relay URL looks wrong");
  const parsed = new URL(u);
  const loopback = ["localhost", "127.0.0.1", "::1"].includes(parsed.hostname);
  if (parsed.protocol !== "https:" && !loopback) throw new Error("Relay URL must start with https://");
  if (!parsed.hostname) throw new Error("Relay URL has no host");
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("Relay URL must be just the relay address");
  }
  return u;
}

// ---------- join ----------
// Request binary v2 (v0.3): u8(2) | uuid | utf(name) |
// pub65 | u8(nSuites) | suite bytes | utf(wrap alg-id).
// Suites are advertised compactly (one byte each); the
// wrap algorithm ID is explicit. Legacy v1 requests
// (u8(1) | uuid | utf(name) | pub65) mean suite 1.
export function joinRequestPayload(s, suites) {
  const offered = (Array.isArray(suites) && suites.length
    ? suites : SUPPORTED_SUITES).map(Number);
  const bin = new Bin().u8(2).uuid(s.deviceId).utf(s.deviceName)
    .bytes(pubRawFromB64(s.devicePubB64)).u8(offered.length);
  for (const suite of offered) bin.u8(suite);
  bin.utf(ALG_WRAP);
  return "BWJOIN1." + b64url(bin.done());
}
// Admin-side parse (also used by tests/vectors; the PWA
// UI only ever shows its own request).
export function parseJoinRequest(payload) {
  const text = String(payload || "").trim();
  if (!text.startsWith("BWJOIN1.")) {
    throw new Error("Not a Barcode Wallet join request");
  }
  const raw = unb64url(text.substring(8));
  const inn = new BinIn(raw);
  const version = inn.u8();
  if (version !== 1 && version !== 2) {
    throw new UnsupportedAlgorithmError(
      "Join request version " + version +
      " not understood — update the app on both phones");
  }
  const deviceId = inn.uuid();
  const deviceName = inn.utf();
  const pubRaw = inn.bytes(65);
  let suites = [1], wrapAlg = ALG_WRAP;
  if (version === 2) {
    const n = inn.u8();
    if (n < 1 || n > 16) throw new Error("join request suites corrupt");
    suites = [];
    for (let i = 0; i < n; i++) suites.push(inn.u8());
    wrapAlg = requireAlg(inn.utf(), ALG_WRAP, "join wrap");
  }
  if (inn.pos !== raw.length) {
    throw new Error("join request has trailing data");
  }
  return { version, deviceId, deviceName, pubRaw,
    pubB64: pubB64FromRaw(pubRaw), suites, wrapAlg,
    legacy: version === 1 };
}
function applyBundle(s, bundle) {
  s.groupId = bundle.groupId;
  s.groupName = bundle.groupName || "";
  s.epoch = bundle.epoch;
  s.groupKeyB64 = bundle.groupKeyB64;
  if ((bundle.adminSeq || 0) >= s.adminSeq) {
    const primary = bundle.primaryRelayUrl || bundle.relayUrl || s.relayUrl;
    if (primary) s.primaryRelayUrl = primary;
    if ("backupRelayUrl" in bundle) s.backupRelayUrl = bundle.backupRelayUrl || "";
    if ("activeRelay" in bundle) s.activeRelay = bundle.activeRelay || "primary";
    ensureRelayConfig(s);
  }
  if (Array.isArray(bundle.members)) {
    s.members = bundle.members.map(normalizeMember);
  }
  s.adminDeviceId = bundle.adminDeviceId || "";
  s.adminSeq = Math.max(s.adminSeq, bundle.adminSeq || 0);
  s.recoverySeq = Math.max(s.recoverySeq, bundle.recoverySeq || 0);
  if (bundle.adminAnnouncement) s.lastAdminAnnouncement = bundle.adminAnnouncement;
  if (!memberById(s, s.deviceId)) {
    s.members.push({ deviceId: s.deviceId, name: s.deviceName,
      pubB64: s.devicePubB64, addedAt: Date.now(), lastSeen: 0, admin: false });
  }
  ensureAdminFields(s);
  s.seenSeq = {};
}
export function normalizeMember(m) {
  m = m || {};
  return { deviceId: m.deviceId || "", name: m.name || "",
    pubB64: m.pubB64 || "", addedAt: m.addedAt || 0,
    lastSeen: m.lastSeen || 0, admin: !!m.admin };
}
// Admin-side response builder (tests/vectors; the PWA
// UI only accepts responses). Binary v3 outer:
// u8(3) | u8(selected suite) | utf(wrap alg-id) |
// wrapped(eph65 || sealed). Inner bundle v2 as before,
// with a trailing backup/active + u8(suite) section
// authenticated by the wrap (the suite byte is the
// authenticated selection; the explicit wrap ID rides
// in the outer label, keeping the response QR smaller).
// Legacy responses: outer u8(2) | wrapped, inner ending
// after the admin member or after backup/active; both
// mean suite 1.
export async function joinResponsePayload(joinerPubB64, bundle, suite) {
  const selected = requireSuite(suite, "join response");
  const inner = new Bin().u8(2).uuid(bundle.forDevice)
    .uuid(bundle.groupId).varint(bundle.epoch)
    .bytes(unb64url(bundle.groupKeyB64))
    .utf(bundle.relayUrl || bundle.primaryRelayUrl || "")
    .utf(bundle.groupName || "")
    .uuid(bundle.adminDeviceId).varint(bundle.adminSeq || 0)
    .varint(bundle.recoverySeq || 0)
    .utf(bundle.adminName || "")
    .bytes(pubRawFromB64(bundle.adminPubB64))
    .varint(bundle.adminAddedAt || 0)
    .utf(bundle.backupRelayUrl || "")
    .u8(bundle.activeRelay === "backup" ? 1 : 0)
    .u8(selected).done();
  const wrapped = await wrapBytesForMember(joinerPubB64, inner);
  const outer = new Bin().u8(3).u8(selected).utf(ALG_WRAP)
    .bytes(wrapped).done();
  return "BWJOIN2." + b64url(outer);
}
export async function acceptJoinResponse(s, payload) {
  const p = String(payload).trim();
  if (!p.startsWith("BWJOIN2.")) throw new Error("Not a Barcode Wallet group response");
  const raw = unb64url(p.substring(8));
  let bundle;
  let selectedSuite = 1;
  if (raw.length > 0 && raw[0] === 0x7b) { // '{' old JSON form
    const o = JSON.parse(dec.decode(raw));
    if (s.deviceId !== o.forDevice) throw new Error("This response is for a different device");
    bundle = await unwrapJsonForMember(s.devicePrivJwk, s.devicePubB64, o.wrapped);
    selectedSuite = requireSuite(bundle.suite, "join response");
  } else {
    const outer = new BinIn(raw);
    const outerVersion = outer.u8();
    let outerSuite = null;
    if (outerVersion === 3) {
      // Validate the selection before unwrapping, so an
      // unsupported suite fails clearly, not as a
      // decryption error.
      outerSuite = requireSuite(outer.u8(), "join response");
      requireAlg(outer.utf(), ALG_WRAP, "join response wrap");
    } else if (outerVersion !== 2) {
      throw new UnsupportedAlgorithmError(
        "Response version " + outerVersion +
        " not understood — update Barcode Wallet on both phones");
    }
    const plain = await unwrapBytesForMember(
      s.devicePrivJwk, s.devicePubB64,
      outer.bytes(raw.length - outer.pos));
    const inn = new BinIn(plain);
    if (inn.u8() !== 2) throw new Error("Response version not understood");
    const forDevice = inn.uuid();
    if (s.deviceId !== forDevice) throw new Error("This response is for a different device");
    bundle = {};
    bundle.groupId = inn.uuid();
    bundle.epoch = inn.varint();
    bundle.groupKeyB64 = b64url(inn.bytes(32));
    bundle.relayUrl = inn.utf();
    bundle.groupName = inn.utf();
    const adminId = inn.uuid();
    bundle.adminDeviceId = adminId;
    bundle.adminSeq = inn.varint();
    bundle.recoverySeq = inn.varint();
    const admin = { deviceId: adminId, name: inn.utf(),
      pubB64: pubB64FromRaw(inn.bytes(65)), addedAt: inn.varint(),
      lastSeen: 0, admin: true };
    bundle.primaryRelayUrl = bundle.relayUrl;
    if (inn.pos < plain.length) {
      bundle.backupRelayUrl = inn.utf();
      bundle.activeRelay = inn.u8() === 1 ? "backup" : "primary";
    }
    if (inn.pos < plain.length) {
      // Authenticated suite selection; must agree with
      // the outer label when both are present.
      const innerSuite = requireSuite(inn.u8(), "join response");
      if (outerSuite != null && innerSuite !== outerSuite) {
        throw new Error("join response suite mismatch");
      }
      selectedSuite = innerSuite;
    } else if (outerSuite != null) selectedSuite = outerSuite;
    if (inn.pos !== plain.length) {
      throw new Error("join response has trailing data");
    }
    bundle.members = [admin];
    bundle.adminAnnouncement = "";
  }
  applyBundle(s, bundle);
  s.cryptoSuite = selectedSuite;
  s.enabled = true;
  s.dirty = true;
  s.joinedAt = Date.now();
}

// ---------- model ----------
export function normalizeItem(o) {
  o = o || {};
  const it = {
    id: o.id || uuid(), vendor: o.vendor || "", amount: o.amount || "",
    category: o.category || "Uncategorised", nature: o.nature || "Other",
    notes: o.notes || "", barcodeValue: o.barcodeValue || "",
    barcodeFormat: o.barcodeFormat || "", expiry: o.expiry || "",
    imageB64: o.imageB64 || "", imageSha256: o.imageSha256 || "",
    imageSize: o.imageSize || 0, imageChunks: o.imageChunks || 0,
    imageDHash: o.imageDHash || "", imageW: o.imageW || 0, imageH: o.imageH || 0,
    imageRotation: normaliseRotation(o.imageRotation || 0),
    ocrText: o.ocrText || "",
    createdAt: o.createdAt || Date.now(),
    updatedAt: o.updatedAt || o.createdAt || Date.now(),
    displayDate: o.displayDate == null ? (o.createdAt || Date.now()) : Math.max(0, o.displayDate),
    needsVerify: !!o.needsVerify, verifiedAt: o.verifiedAt || 0,
    used: !!o.used, usedAt: o.usedAt || 0,
    protectedCode: !!o.protectedCode,
    deleted: !!o.deleted, deletedAt: o.deletedAt || 0,
    pin: o.pin || "", tagId: o.tagId || "",
    pinned: !!o.pinned, pinnedAt: o.pinnedAt || 0,
    marker: normalizeMarker(o.marker || ""),
    spends: (o.spends || []).map(normalizeSpend),
  };
  if (it.imageB64 && it.imageB64.startsWith("BWREF:")) {
    const r = refDecode(it.imageB64.substring(6));
    it.imageB64 = "";
    if (r) { it.imageSha256 = r.sha; it.imageSize = r.size; it.imageChunks = r.chunks; }
  }
  if (!it.tagId && Array.isArray(o.tagIds) && o.tagIds.length) it.tagId = o.tagIds[0];
  return it;
}
export function normalizeSpend(o) {
  o = o || {};
  return { id: o.id || uuid(), ts: o.ts || Date.now(),
    amount: o.amount || 0, note: o.note || "",
    kind: o.kind === "balance" ? "balance" : "spend",
    balanceAfter: o.balanceAfter == null ? NaN : o.balanceAfter };
}
export function normaliseRotation(deg) {
  const d = ((deg % 360) + 360) % 360;
  return Math.floor(d / 90) * 90;
}
const MARKERS = ["", "star", "heart", "money", "face", "gift", "ticket"];
export function normalizeMarker(m) { return MARKERS.includes(m) ? m : ""; }
export const MARKER_EMOJI = { star: "⭐", heart: "❤️", money: "💰",
  face: "🙂", gift: "🎁", ticket: "🎟️" };
export const MARKER_IDS = MARKERS.slice(1);
export const MARKER_LABELS = { star: "Star", heart: "Heart",
  money: "Money", face: "Face", gift: "Gift", ticket: "Ticket" };
// v0.8 state language: active/on = full-colour filled
// icon, inactive/off = hollow outline icon.
export function stateFilled(active) { return !!active; }
// v0.10 pinch zoom (Android v0.46 parity): 50%-300%
// of fit, pan bounded, shrink/fit recentres.
export const ZOOM_MIN = 0.5;
export const ZOOM_MAX = 3;
export function zoomClamp(scale) {
  if (!Number.isFinite(scale)) return 1;
  return Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, scale));
}
export function zoomPanClamp(scale, tx, ty, w, h) {
  const s = zoomClamp(scale);
  if (s <= 1 || !(w > 0) || !(h > 0)) return { scale: s, tx: 0, ty: 0 };
  const mx = w * (s - 1) / 2, my = h * (s - 1) / 2;
  return { scale: s,
    tx: Math.min(mx, Math.max(-mx, tx || 0)),
    ty: Math.min(my, Math.max(-my, ty || 0)) };
}
export function checkBalanceState(deleted, hasTag, checkUrl) {
  if (deleted) return "hidden";
  if (!hasTag) return "disabled";
  return resolveCheckUrl(checkUrl, "") ? "open" : "setLink";
}
// {code} replaced only because the user set it in the
// tag link; {pin} refused, PIN never sent. http(s) only.
export function resolveCheckUrl(raw, barcodeValue) {
  let url = String(raw || "").trim();
  if (!url || /\{pin\}/i.test(url) || /\s/.test(url)) return null;
  if (!/^https?:\/\//i.test(url)) {
    if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(url)) return null;
    url = "https://" + url;
  }
  let parsed;
  try {
    parsed = new URL(url.replaceAll("{code}", "BWCODE"));
  } catch (e) { return null; }
  if (!/^https?:$/.test(parsed.protocol) || parsed.username ||
      parsed.password || !parsed.hostname.includes(".")) {
    return null;
  }
  return url.replaceAll("{code}",
    encodeURIComponent(barcodeValue || ""));
}
export function itemTitle(it) {
  if (it.vendor.trim()) return it.vendor.trim();
  if (it.barcodeValue.trim()) return "Barcode " + it.barcodeValue.trim();
  return "Untitled item";
}
export function startValue(it) {
  const num = String(it.amount).replace(/[^0-9.]/g, "");
  if (!num) return NaN;
  const v = parseFloat(num);
  return isNaN(v) ? NaN : v;
}
export function currencySymbol(it) {
  const a = String(it.amount).trim();
  if (a.startsWith("HK$")) return "HK$";
  if (a.startsWith("£")) return "£";
  if (a.startsWith("€")) return "€";
  if (a.startsWith("$")) return "$";
  return "£";
}
export function currencyCode(it) {
  return { "£": "GBP", "€": "EUR", "$": "USD", "HK$": "HKD" }[currencySymbol(it)];
}
export function isBalanceUpdate(sp) {
  return sp.kind === "balance" && !isNaN(sp.balanceAfter);
}
export function balance(it) {
  let b = startValue(it);
  let known = !isNaN(b);
  const sorted = [...it.spends].sort((x, y) => x.ts - y.ts);
  for (const sp of sorted) {
    if (isBalanceUpdate(sp)) { b = sp.balanceAfter; known = true; }
    else if (known) b -= sp.amount;
  }
  return known ? b : NaN;
}
export function moneyText(symbol, v) {
  return symbol + v.toFixed(2);
}
export function balanceText(it) {
  const b = balance(it);
  return isNaN(b) ? "" : moneyText(currencySymbol(it), b);
}
export function parseMoney(raw) {
  if (raw == null) return NaN;
  const s = String(raw).trim().replace(/HK\$/g, "").replace(/£/g, "")
    .replace(/€/g, "").replace(/\$/g, "").replace(/,/g, "")
    .replace(/ /g, "");
  if (!s || !/^(\d+(\.\d{1,2})?|\.\d{1,2})$/.test(s)) return NaN;
  const v = parseFloat(s);
  if (v < 0 || v > 1e9) return NaN;
  return Math.round(v * 100) / 100;
}
export function applyCurrentBalance(it, entered, note, ts) {
  const cur = balance(it);
  if (!isNaN(cur) && Math.abs(cur - entered) < 0.005) return null;
  const sp = { id: uuid(), ts, amount: isNaN(cur) ? 0
      : Math.round((cur - entered) * 100) / 100,
    note: (note || "").trim(), kind: "balance", balanceAfter: entered };
  it.spends.push(sp);
  return sp;
}
// Item JSON in Android field order (merge tie-break hash).
export function itemToJson(it) {
  const o = {};
  o.id = it.id; o.vendor = it.vendor; o.amount = it.amount;
  o.category = it.category; o.nature = it.nature; o.notes = it.notes;
  o.barcodeValue = it.barcodeValue; o.barcodeFormat = it.barcodeFormat;
  o.expiry = it.expiry; o.imageB64 = it.imageB64;
  o.imageSha256 = it.imageSha256; o.imageSize = it.imageSize;
  o.imageChunks = it.imageChunks; o.imageDHash = it.imageDHash;
  o.imageW = it.imageW; o.imageH = it.imageH;
  o.imageRotation = it.imageRotation; o.ocrText = it.ocrText;
  o.createdAt = it.createdAt; o.updatedAt = it.updatedAt;
  o.displayDate = it.displayDate; o.needsVerify = it.needsVerify;
  o.verifiedAt = it.verifiedAt; o.used = it.used; o.usedAt = it.usedAt;
  o.protectedCode = it.protectedCode; o.deleted = it.deleted;
  o.deletedAt = it.deletedAt; o.pin = it.pin; o.tagId = it.tagId;
  o.tagIds = it.tagId ? [it.tagId] : [];
  o.pinned = it.pinned; o.pinnedAt = it.pinnedAt; o.marker = it.marker;
  o.spends = it.spends.map((sp) => {
    const s = { id: sp.id, ts: sp.ts, amount: sp.amount,
      note: sp.note, kind: sp.kind };
    if (!isNaN(sp.balanceAfter)) s.balanceAfter = sp.balanceAfter;
    return s;
  });
  return o;
}
export function normalizeTag(o) {
  o = o || {};
  const t = { id: o.id || uuid(), name: o.name || "",
    emoji: o.emoji || "🏷️",
    colour: o.colour == null ? 0xFF0B6E4F : o.colour,
    colour2: o.colour2 || 0,
    colourSplit: !o.colour2 ? "" : normalizeSplit(o.colourSplit || ""),
    logoB64: o.logoB64 || "", logoSha256: o.logoSha256 || "",
    logoSize: o.logoSize || 0, logoChunks: o.logoChunks || 0,
    categoryId: o.categoryId || "", monogram: o.monogram || "",
    checkUrl: o.checkUrl || "", protectedTag: !!o.protectedTag,
    sortOrder: o.sortOrder || 0,
    createdAt: o.createdAt || Date.now(),
    updatedAt: o.updatedAt || o.createdAt || Date.now() };
  if (t.logoB64 && t.logoB64.startsWith("BWREF:")) {
    const r = refDecode(t.logoB64.substring(6));
    t.logoB64 = "";
    if (r) { t.logoSha256 = r.sha; t.logoSize = r.size; t.logoChunks = r.chunks; }
  }
  return t;
}
export function normalizeSplit(s) {
  return ["vertical", "horizontal", "diagonal"].includes(s) ? s : "diagonal";
}
export function tagToJson(t) {
  return { id: t.id, name: t.name, emoji: t.emoji, colour: t.colour,
    colour2: t.colour2, colourSplit: t.colourSplit || "",
    logoB64: t.logoB64, logoSha256: t.logoSha256, logoSize: t.logoSize,
    logoChunks: t.logoChunks, categoryId: t.categoryId,
    monogram: t.monogram, checkUrl: t.checkUrl || "",
    protectedTag: t.protectedTag, sortOrder: t.sortOrder,
    createdAt: t.createdAt, updatedAt: t.updatedAt };
}
export function normalizeCategory(o) {
  o = o || {};
  return { id: o.id || uuid(), name: o.name || "",
    sortOrder: o.sortOrder || 0, colour: o.colour || 0,
    createdAt: o.createdAt || Date.now(),
    updatedAt: o.updatedAt || o.createdAt || Date.now() };
}
export function categoryToJson(c) {
  return { id: c.id, name: c.name, sortOrder: c.sortOrder,
    colour: c.colour, createdAt: c.createdAt, updatedAt: c.updatedAt };
}
export function normalizeLog(o) {
  o = o || {};
  return { id: o.id || uuid(), ts: o.ts || Date.now(),
    action: o.action || "", itemId: o.itemId || "", title: o.title || "",
    tagId: o.tagId || "", tagName: o.tagName || "", amount: o.amount || "",
    balance: o.balance || "", deletedAt: o.deletedAt || 0,
    purgedAt: o.purgedAt || 0, detail: o.detail || "",
    snapshot: o.snapshot || "",
    affectedIds: Array.isArray(o.affectedIds) ? o.affectedIds : [] };
}
export function logToJson(e) {
  return { id: e.id, ts: e.ts, action: e.action, itemId: e.itemId,
    title: e.title, tagId: e.tagId, tagName: e.tagName,
    amount: e.amount, balance: e.balance, deletedAt: e.deletedAt,
    purgedAt: e.purgedAt, detail: e.detail, snapshot: e.snapshot,
    affectedIds: e.affectedIds };
}

// ---------- image references (SyncImages) ----------
export const SINGLE_MAX = 8 * 1024 * 1024;
export const CHUNK_BYTES = 4 * 1024 * 1024;
export function chunkCount(size) {
  if (size <= 0) return 0;
  if (size <= SINGLE_MAX) return 1;
  return Math.ceil(size / CHUNK_BYTES);
}
export function refEncode(r) { return r.sha + ":" + r.size + ":" + r.chunks; }
export function refDecode(s) {
  if (!s) return null;
  const p = String(s).trim().split(":");
  if (p.length !== 3) return null;
  const r = { sha: p[0], size: parseInt(p[1], 10), chunks: parseInt(p[2], 10) };
  return r.sha.length === 64 && r.size > 0 && r.chunks === chunkCount(r.size) ? r : null;
}
export async function refForBytes(bytes) {
  if (!bytes || !bytes.length) return null;
  return { sha: await sha256Hex(bytes), size: bytes.length,
    chunks: chunkCount(bytes.length) };
}
export async function ensureItemRef(it) {
  const bytes = unb64std(it.imageB64);
  if (bytes && bytes.length) {
    const r = await refForBytes(bytes);
    it.imageSha256 = r.sha; it.imageSize = r.size; it.imageChunks = r.chunks;
    return r;
  }
  const r = { sha: it.imageSha256 || "", size: it.imageSize, chunks: it.imageChunks };
  return r.sha.length === 64 && r.size > 0 && r.chunks === chunkCount(r.size) ? r : null;
}
export async function ensureTagRef(t) {
  const bytes = unb64std(t.logoB64);
  if (bytes && bytes.length) {
    const r = await refForBytes(bytes);
    t.logoSha256 = r.sha; t.logoSize = r.size; t.logoChunks = r.chunks;
    return r;
  }
  const r = { sha: t.logoSha256 || "", size: t.logoSize, chunks: t.logoChunks };
  return r.sha.length === 64 && r.size > 0 && r.chunks === chunkCount(r.size) ? r : null;
}
export async function imageBlobId(groupKeyRaw, groupId, epoch, ref) {
  return b64url(await hmac(groupKeyRaw,
    enc.encode("bw-img-v1|" + groupId + "|" + epoch + "|" + ref.sha)));
}
export async function imageSlot(groupKeyRaw, groupId, epoch, ref, chunk) {
  const base = "img-" + await imageBlobId(groupKeyRaw, groupId, epoch, ref);
  return ref.chunks === 1 ? base : base + "-" + chunk;
}
function imageAad(groupId, epoch, blobId, ref, chunk) {
  return "bw-img-v1|" + groupId + "|" + epoch + "|" + blobId + "|" +
    chunk + "/" + ref.chunks + "|" + ref.sha + "|" + ref.size;
}
export async function sealImageChunk(groupKeyRaw, groupId, epoch, ref, chunk, plain) {
  const id = await imageBlobId(groupKeyRaw, groupId, epoch, ref);
  return sealEnvelope(groupKeyRaw, plain,
    imageAad(groupId, epoch, id, ref, chunk));
}
export async function openImageChunk(groupKeyRaw, groupId, epoch, ref, chunk, sealed) {
  const id = await imageBlobId(groupKeyRaw, groupId, epoch, ref);
  return openEnvelope(groupKeyRaw, sealed,
    imageAad(groupId, epoch, id, ref, chunk), "image blob");
}
export function chunkSlice(bytes, ref, chunk) {
  if (ref.chunks === 1) return bytes;
  const off = chunk * CHUNK_BYTES;
  return bytes.subarray(off, Math.min(bytes.length, off + CHUNK_BYTES));
}
export async function verifyImage(bytes, ref) {
  return bytes && bytes.length === ref.size &&
    (await sha256Hex(bytes)) === ref.sha;
}

// ---------- wallet PIN (PinLogic) ----------
export const PIN_ITERATIONS = 310000;
export function validPin(pin) {
  return typeof pin === "string" && /^[0-9]{4,6}$/.test(pin);
}
export function verifierFromJson(o) {
  if (!o) return null;
  // Unknown KDF ID: reject loudly. Returning null here
  // would silently drop the PIN verifier (a fallback).
  const alg = requireAlg(o.alg, ALG_KDF, "wallet PIN verifier");
  const v = { salt: o.salt || "", hash: o.hash || "", alg,
    iter: o.iter || PIN_ITERATIONS, len: o.len || 0,
    updatedAt: o.updatedAt || 0, setBy: o.setBy || "" };
  if (v.iter < 100000) v.iter = PIN_ITERATIONS;
  return v.salt && v.hash && v.len >= 4 && v.len <= 6 ? v : null;
}
export function verifierToJson(v) {
  return { salt: v.salt, hash: v.hash,
    alg: requireAlg(v.alg, ALG_KDF, "wallet PIN verifier"),
    iter: v.iter, len: v.len,
    updatedAt: v.updatedAt, setBy: v.setBy };
}
async function pbkdf2(password, salt, iterations, bits) {
  const k = await subtle.importKey("raw", enc.encode(password),
    "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" }, k, bits));
}
export async function verifyPin(v, pin) {
  if (v) requireAlg(v.alg, ALG_KDF, "wallet PIN verifier");
  if (!v || !pin || pin.length !== v.len) return false;
  try {
    const salt = unb64std(v.salt);
    const expected = unb64std(v.hash);
    const actual = await pbkdf2(pin, salt, v.iter, 256);
    return timingSafeEqual(expected, actual);
  } catch (e) { return false; }
}
export function pinDelayAfterFailures(failures) {
  if (failures < 3) return 0;
  return Math.min(30000 << Math.min(failures - 3, 5), 15 * 60000);
}
// Admin-authority acceptance shared by PIN verifier and
// auto-lock config: only the admin's own snapshot
// (from == admin == setBy), newer wins, stale
// pre-transfer admin rejected.
export function acceptRemoteAdminValue(local, remote, remoteFrom,
    remoteAdmin, remoteAdminSeq, localAdmin, localAdminSeq) {
  if (!remote) return false;
  if (!remoteFrom || remoteFrom !== remoteAdmin ||
      remoteFrom !== remote.setBy) return false;
  if (localAdmin && localAdmin !== remoteAdmin &&
      remoteAdminSeq < localAdminSeq) return false;
  if (!local) return true;
  if (local.updatedAt === remote.updatedAt &&
      JSON.stringify(local) === JSON.stringify(remote)) return false;
  return remote.updatedAt > local.updatedAt;
}
export function newestAdminValue(a, b) {
  if (!a) return b;
  if (!b) return a;
  return b.updatedAt > a.updatedAt ? b : a;
}

// ---------- high-value auto-lock (v0.31) ----------
export const AUTOLOCK_CURRENCIES = ["GBP", "EUR", "USD", "HKD"];
export const CURRENCY_SYMBOL = { GBP: "£", EUR: "€", USD: "$", HKD: "HK$" };
export function autoLockFromJson(o) {
  if (!o || typeof o !== "object") return null;
  const amount = typeof o.amount === "number" ? o.amount : NaN;
  if (isNaN(amount) || amount < 0) return null;
  let currency = String(o.currency || "GBP").toUpperCase();
  if (!AUTOLOCK_CURRENCIES.includes(currency)) currency = "GBP";
  return { amount, currency, updatedAt: o.updatedAt || 0, setBy: o.setBy || "" };
}
export function autoLockToJson(c) {
  return { amount: c.amount, currency: c.currency,
    updatedAt: c.updatedAt, setBy: c.setBy };
}
export function autoLockEnabled(c) {
  return !!c && c.amount > 0;
}
// Strictly over threshold, same currency, known balance
// (balance() falls back to starting amount). Other
// currencies and unknown balances never auto-lock.
export function overAutoLockThreshold(it, config) {
  if (!autoLockEnabled(config)) return false;
  if (currencyCode(it) !== config.currency) return false;
  const b = balance(it);
  return !isNaN(b) && b > config.amount;
}
export function applyAutoLock(items, config, now) {
  let n = 0;
  if (!autoLockEnabled(config)) return 0;
  for (const it of items) {
    if (!it.protectedCode && overAutoLockThreshold(it, config)) {
      it.protectedCode = true;
      it.updatedAt = Math.max(it.updatedAt, now);
      n++;
    }
  }
  return n;
}
export function autoLockReason(it, config) {
  if (!overAutoLockThreshold(it, config)) return "";
  return "Over " + moneyText(CURRENCY_SYMBOL[config.currency], config.amount) +
    " auto-lock threshold";
}

// ---------- sync data ----------
export function newData() {
  return { items: [], tags: [], categories: [], pendingIcons: {},
    pendingIconRefs: {}, syncVersion: 2, log: [], tombstones: [],
    binRetentionDays: 90, fromDeviceId: "", fromDeviceName: "",
    seq: 0, sentAt: 0, epoch: 0, members: [], adminSeq: 0,
    adminDeviceId: "", adminAnnouncement: "",
    pinVerifier: null, autoLock: null, cryptoSuite: 1 };
}
function sanitizeLogSnapshot(snapshot) {
  // Android rewrites embedded logoB64/imageB64 to BWREF
  // markers in snapshots. The PWA never creates such log
  // entries; when republishing merged logs, strip inline
  // image bytes the same way (bytes travel as blobs and
  // the marker form is what Android expects back).
  if (!snapshot || !snapshot.includes("B64")) return snapshot || "";
  try {
    const o = JSON.parse(snapshot);
    const walk = (x) => {
      if (Array.isArray(x)) { x.forEach(walk); return; }
      if (x && typeof x === "object") {
        for (const k of Object.keys(x)) {
          if ((k === "logoB64" || k === "imageB64") &&
              typeof x[k] === "string" && x[k] &&
              !x[k].startsWith("BWREF:")) {
            // Without the ref we cannot marker it; drop
            // bytes rather than bloat/leak into snapshot.
            x[k] = "";
          } else walk(x[k]);
        }
      }
    };
    walk(o);
    return JSON.stringify(o);
  } catch (e) { return snapshot; }
}
export async function dataToJson(d) {
  const o = {};
  o.syncVersion = 2;
  // Explicit algorithm IDs for the snapshot and the
  // image blobs it references (chunk envelope carries
  // the AEAD ID; ref hashes are ALG_HASH).
  o.crypto = { suite: requireSuite(d.cryptoSuite, "sync snapshot"),
    aead: ALG_AEAD, hash: ALG_HASH, mac: ALG_HMAC };
  o.fromDeviceId = d.fromDeviceId;
  o.fromDeviceName = d.fromDeviceName;
  o.seq = d.seq; o.sentAt = d.sentAt; o.epoch = d.epoch;
  o.items = [];
  for (const it of d.items) {
    await ensureItemRef(it);
    const j = itemToJson(it);
    j.imageB64 = "";
    o.items.push(j);
  }
  o.tags = [];
  for (const t of d.tags) {
    await ensureTagRef(t);
    const j = tagToJson(t);
    j.logoB64 = "";
    o.tags.push(j);
  }
  o.tagCategories = d.categories.map(categoryToJson);
  o.pendingIconRefs = {};
  for (const [k, v] of Object.entries(d.pendingIcons)) {
    const bytes = unb64std(v);
    const r = bytes ? await refForBytes(bytes) : null;
    if (r) o.pendingIconRefs[k] = refEncode(r);
  }
  for (const [k, v] of Object.entries(d.pendingIconRefs)) {
    if (!(k in o.pendingIconRefs)) o.pendingIconRefs[k] = v;
  }
  o.pendingIcons = {};
  o.log = d.log.map((e) => {
    const j = logToJson(e);
    j.snapshot = sanitizeLogSnapshot(e.snapshot);
    return j;
  });
  o.tombstones = d.tombstones.map((t) =>
    ({ kind: t.kind, id: t.id, ts: t.ts }));
  o.binRetentionDays = d.binRetentionDays;
  o.members = d.members.map((m) => ({ deviceId: m.deviceId,
    name: m.name, pubB64: m.pubB64, addedAt: m.addedAt,
    lastSeen: m.lastSeen, admin: m.admin }));
  o.adminSeq = d.adminSeq;
  o.adminDeviceId = d.adminDeviceId;
  o.adminAnnouncement = d.adminAnnouncement;
  if (d.pinVerifier) o.pinVerifier = verifierToJson(d.pinVerifier);
  if (d.autoLock) o.autoLock = autoLockToJson(d.autoLock);
  return o;
}
export function dataFromJson(o) {
  const d = newData();
  if (!o) return d;
  d.syncVersion = o.syncVersion == null ? 1 : o.syncVersion;
  if (o.crypto) {
    d.cryptoSuite = requireSuite(o.crypto.suite, "sync snapshot");
    requireAlg(o.crypto.aead, ALG_AEAD, "sync snapshot");
    requireAlg(o.crypto.hash, ALG_HASH, "sync snapshot hash");
    requireAlg(o.crypto.mac, ALG_HMAC, "sync snapshot MAC");
  }
  d.fromDeviceId = o.fromDeviceId || "";
  d.fromDeviceName = o.fromDeviceName || "";
  d.seq = o.seq || 0; d.sentAt = o.sentAt || 0; d.epoch = o.epoch || 0;
  d.items = (o.items || []).map(normalizeItem);
  d.tags = (o.tags || []).map(normalizeTag);
  d.categories = (o.tagCategories || []).map(normalizeCategory);
  d.pendingIcons = {};
  for (const [k, v] of Object.entries(o.pendingIcons || {})) {
    if (v) d.pendingIcons[k] = v;
  }
  d.pendingIconRefs = {};
  for (const [k, v] of Object.entries(o.pendingIconRefs || {})) {
    if (refDecode(v)) d.pendingIconRefs[k] = v;
  }
  d.log = (o.log || []).map(normalizeLog);
  d.tombstones = (o.tombstones || []).map((t) =>
    ({ kind: t.kind || "", id: t.id || "", ts: t.ts || 0 }));
  d.adminSeq = o.adminSeq || 0;
  d.adminDeviceId = o.adminDeviceId || "";
  d.adminAnnouncement = o.adminAnnouncement || "";
  d.pinVerifier = verifierFromJson(o.pinVerifier);
  d.autoLock = autoLockFromJson(o.autoLock);
  d.binRetentionDays = o.binRetentionDays == null ? 90 : o.binRetentionDays;
  d.members = (o.members || []).map(normalizeMember);
  return d;
}

// ---------- merge (SyncMerge) ----------
async function contentHash(json) {
  return sha256Hex(enc.encode(json));
}
async function remoteWins(localUpd, localJson, remoteUpd, remoteJson) {
  if (remoteUpd !== localUpd) return remoteUpd > localUpd;
  return (await contentHash(remoteJson)) > (await contentHash(localJson));
}
async function itemSyncJson(it) {
  await ensureItemRef(it);
  const o = itemToJson(it);
  o.imageB64 = "";
  return o;
}
async function tagSyncJson(t) {
  await ensureTagRef(t);
  const o = tagToJson(t);
  o.logoB64 = "";
  return o;
}
async function preserveImage(winner, loser) {
  const wr = await ensureItemRef(winner);
  const lr = await ensureItemRef(loser);
  const winnerHas = !!winner.imageB64, loserHas = !!loser.imageB64;
  if (!winnerHas && loserHas && (!wr || (lr && wr.sha === lr.sha))) {
    winner.imageB64 = loser.imageB64;
    await ensureItemRef(winner);
  }
}
async function preserveLogo(winner, loser) {
  const wr = await ensureTagRef(winner);
  const lr = await ensureTagRef(loser);
  const winnerHas = !!winner.logoB64, loserHas = !!loser.logoB64;
  if (!winnerHas && loserHas && (!wr || (lr && wr.sha === lr.sha))) {
    winner.logoB64 = loser.logoB64;
    await ensureTagRef(winner);
  }
}
export function migrateProtectedTags(items, tags, now) {
  let moved = 0;
  for (const t of tags) {
    if (!t.protectedTag) continue;
    t.protectedTag = false;
    t.updatedAt = Math.max(t.updatedAt, now);
    for (const it of items) {
      if (it.tagId === t.id && !it.protectedCode) {
        it.protectedCode = true;
        it.updatedAt = Math.max(it.updatedAt, now);
        moved++;
      }
    }
  }
  return moved;
}
export const LOG_CAP = 500;
export function mergeLogs(existing, incoming) {
  const byId = new Map(existing.map((e) => [e.id, e]));
  for (const e of incoming) if (!byId.has(e.id)) byId.set(e.id, e);
  const all = [...byId.values()].sort((a, b) => a.ts - b.ts);
  return all.slice(Math.max(0, all.length - LOG_CAP));
}
export async function mergeData(local, remote) {
  const rep = { itemsAdded: 0, itemsUpdated: 0, itemsPurged: 0,
    tagsAdded: 0, tagsUpdated: 0, categoriesAdded: 0,
    categoriesUpdated: 0, spendsAdded: 0, pinVerifierChanged: false,
    autoLockChanged: false, duplicateBarcodes: [] };
  rep.changed = () => rep.itemsAdded + rep.itemsUpdated + rep.itemsPurged +
    rep.tagsAdded + rep.tagsUpdated + rep.categoriesAdded +
    rep.categoriesUpdated + rep.spendsAdded > 0 ||
    rep.pinVerifierChanged || rep.autoLockChanged;

  const tombs = new Map();
  for (const t of local.tombstones) tombs.set(t.kind + "|" + t.id, t);
  for (const t of remote.tombstones) {
    const k = t.kind + "|" + t.id;
    const cur = tombs.get(k);
    if (!cur || t.ts > cur.ts) tombs.set(k, t);
  }
  local.tombstones = [...tombs.values()].sort((a, b) => a.ts - b.ts);

  const cats = new Map(local.categories.map((c) => [c.id, c]));
  for (const rc of remote.categories) {
    const lc = cats.get(rc.id);
    if (!lc) { cats.set(rc.id, rc); rep.categoriesAdded++; }
    else if (await remoteWins(lc.updatedAt, JSON.stringify(categoryToJson(lc)),
        rc.updatedAt, JSON.stringify(categoryToJson(rc)))) {
      cats.set(rc.id, rc); rep.categoriesUpdated++;
    }
  }
  for (const c of [...cats.values()]) {
    if (c.id === "cat-other") continue;
    const t = tombs.get("category|" + c.id);
    if (t && t.ts >= c.updatedAt) cats.delete(c.id);
  }
  local.categories = [...cats.values()];

  const tags = new Map(local.tags.map((t) => [t.id, t]));
  for (const rt of remote.tags) {
    const lt = tags.get(rt.id);
    if (!lt) { tags.set(rt.id, rt); rep.tagsAdded++; }
    else {
      const winner = await remoteWins(lt.updatedAt,
        JSON.stringify(await tagSyncJson(lt)), rt.updatedAt,
        JSON.stringify(await tagSyncJson(rt))) ? rt : lt;
      const loser = winner === rt ? lt : rt;
      if (winner === rt) rep.tagsUpdated++;
      await preserveLogo(winner, loser);
      tags.set(rt.id, winner);
    }
  }
  for (const t of [...tags.values()]) {
    const tb = tombs.get("tag|" + t.id);
    if (tb && tb.ts >= t.updatedAt) tags.delete(t.id);
  }
  local.tags = [...tags.values()];

  const items = new Map(local.items.map((it) => [it.id, it]));
  for (const ri of remote.items) {
    const li = items.get(ri.id);
    if (!li) { items.set(ri.id, ri); rep.itemsAdded++; }
    else {
      const have = new Set(li.spends.map((sp) => sp.id));
      const union = [...li.spends];
      for (const sp of ri.spends) {
        if (!have.has(sp.id)) { union.push(sp); rep.spendsAdded++; }
      }
      const winner = await remoteWins(li.updatedAt,
        JSON.stringify(await itemSyncJson(li)), ri.updatedAt,
        JSON.stringify(await itemSyncJson(ri))) ? ri : li;
      if (winner === ri) rep.itemsUpdated++;
      await preserveImage(winner, winner === ri ? li : ri);
      winner.spends = union;
      let maxSpendTs = 0;
      for (const sp of union) maxSpendTs = Math.max(maxSpendTs, sp.ts);
      winner.updatedAt = Math.max(winner.updatedAt, maxSpendTs);
      items.set(ri.id, winner);
    }
  }
  for (const it of items.values()) {
    it.spends = it.spends.filter((sp) => {
      const tb = tombs.get("spend|" + sp.id);
      return !(tb && tb.ts >= sp.ts);
    });
  }
  const kept = [];
  for (const it of items.values()) {
    const tb = tombs.get("item|" + it.id);
    if (tb && tb.ts >= it.updatedAt) rep.itemsPurged++;
    else kept.push(it);
  }
  local.items = kept;

  const tagIds = new Set(local.tags.map((t) => t.id));
  for (const it of local.items) {
    if (it.tagId && !tagIds.has(it.tagId)) it.tagId = "";
  }
  const catIds = new Set(local.categories.map((c) => c.id));
  for (const t of local.tags) {
    if (!catIds.has(t.categoryId)) t.categoryId = "cat-other";
  }

  for (const [k, v] of Object.entries(remote.pendingIcons)) {
    if (!(k in local.pendingIcons)) {
      local.pendingIcons[k] = v;
      delete local.pendingIconRefs[k];
    }
  }
  for (const [k, v] of Object.entries(remote.pendingIconRefs)) {
    if (!(k in local.pendingIcons) && !(k in local.pendingIconRefs)) {
      local.pendingIconRefs[k] = v;
    }
  }
  for (const k of Object.keys(local.pendingIcons)) {
    delete local.pendingIconRefs[k];
  }

  const localLog = new Map(local.log.map((e) => [e.id, e]));
  for (const re of remote.log) {
    const le = localLog.get(re.id);
    if (le && le.snapshot && le.snapshot.includes("BWREF:") &&
        re.snapshot && !re.snapshot.includes("BWREF:")) {
      le.snapshot = re.snapshot;
    }
  }
  local.log = mergeLogs(local.log, remote.log);

  if (acceptRemoteAdminValue(local.pinVerifier, remote.pinVerifier,
      remote.fromDeviceId, remote.adminDeviceId, remote.adminSeq,
      local.adminDeviceId, local.adminSeq)) {
    local.pinVerifier = remote.pinVerifier;
    rep.pinVerifierChanged = true;
  }
  if (acceptRemoteAdminValue(local.autoLock, remote.autoLock,
      remote.fromDeviceId, remote.adminDeviceId, remote.adminSeq,
      local.adminDeviceId, local.adminSeq)) {
    local.autoLock = remote.autoLock;
    rep.autoLockChanged = true;
  }
  migrateProtectedTags(local.items, local.tags, Date.now());
  applyAutoLock(local.items, local.autoLock, Date.now());

  const byCode = new Map();
  for (const it of local.items) {
    if (it.deleted) continue;
    const v = (it.barcodeValue || "").trim();
    if (!v) continue;
    const k = it.barcodeFormat + "|" + v;
    if (!byCode.has(k)) byCode.set(k, []);
    byCode.get(k).push(it);
  }
  for (const list of byCode.values()) {
    if (list.length > 1) rep.duplicateBarcodes.push(itemTitle(list[0]));
  }
  return rep;
}
export async function applyPreserving(local, result) {
  const resultIds = new Set(result.items.map((it) => it.id));
  const resultUpdated = new Map(result.items.map((it) => [it.id, it.updatedAt]));
  let localChanges = false;
  const curIds = new Set();
  for (const it of local.items) {
    curIds.add(it.id);
    const ru = resultUpdated.get(it.id);
    if (ru == null || it.updatedAt > ru) localChanges = true;
  }
  if (local.pinVerifier && (!result.pinVerifier ||
      local.pinVerifier.updatedAt > result.pinVerifier.updatedAt)) {
    localChanges = true;
  }
  if (local.autoLock && (!result.autoLock ||
      local.autoLock.updatedAt > result.autoLock.updatedAt)) {
    localChanges = true;
  }
  const vettedPin = newestAdminValue(local.pinVerifier, result.pinVerifier);
  const vettedAutoLock = newestAdminValue(local.autoLock, result.autoLock);
  for (const tb of local.tombstones) {
    if (tb.kind === "item" && resultIds.has(tb.id) && !curIds.has(tb.id)) {
      localChanges = true;
    }
  }
  await mergeData(local, result);
  local.pinVerifier = vettedPin;
  local.autoLock = vettedAutoLock;
  applyAutoLock(local.items, local.autoLock, Date.now());
  return localChanges;
}

// ---------- admin announcements ----------
export function announcementCanonical(o) {
  return "bw-admin-v1|" + (o.kind || "") + "|" + (o.groupId || "") +
    "|" + (o.epoch || 0) + "|" + (o.from || "") + "|" + (o.to || "") +
    "|" + String(o.toName || "").replace(/\|/g, " ") +
    "|" + (o.toPub || "") + "|" + (o.adminSeq || 0) +
    "|" + (o.recoverySeq || 0) + "|" + (o.ts || 0) +
    "|" + (o.nonce || "") +
    (!o.relayUrl ? "" : "|relay:" + o.relayUrl) +
    (!("primaryUrl" in o) ? "" :
      "|primary:" + (o.primaryUrl || "") +
      "|backup:" + (o.backupUrl || "") +
      "|active:" + (o.activeRelay || "")) +
    // Algorithm IDs are bound into the signature when
    // present; legacy announcements sign the old string.
    (!o.alg ? "" : "|alg:" + o.alg) +
    (o.suite == null ? "" : "|suite:" + o.suite);
}
export async function applyAdminAnnouncement(s, o, depth) {
  depth = depth || 0;
  if (!o || depth > 24) return "invalid";
  ensureAdminFields(s);
  if (o.bw !== "admin1") return "invalid";
  if (s.groupId !== o.groupId) return "invalid";
  const seq = o.adminSeq || 0;
  if (seq <= s.adminSeq) return "stale";
  try {
    requireAlg(o.alg, ALG_SIGNING, "admin announcement");
    requireAlg(o.hashAlg, ALG_HASH, "admin announcement hash");
    requireSuite(o.suite, "admin announcement");
  } catch (e) { return "unsupported-algorithm"; }
  const from = o.from || "";
  if (from !== s.adminDeviceId) {
    if (o.prev) {
      try {
        const r = await applyAdminAnnouncement(s, JSON.parse(o.prev), depth + 1);
        if (r === "unsupported-algorithm") return r;
        if (r === "applied") return applyAdminAnnouncement(s, o, depth + 1);
      } catch (e) { /* fall through */ }
    }
    return "invalid";
  }
  const signer = memberById(s, from);
  const signerPub = signer ? signer.pubB64
    : (from === s.deviceId ? s.devicePubB64 : "");
  if (!signerPub) return "invalid";
  if (!await ecdsaVerify(signerPub, announcementCanonical(o), o.sig || "")) {
    return "invalid";
  }
  if ((o.recoverySeq || 0) < s.recoverySeq) return "invalid";
  const kind = o.kind, to = o.to || "";
  if (kind === "transfer") {
    if (to === from || !memberById(s, to)) return "invalid";
    s.adminDeviceId = to;
  } else if (kind === "recovery-armed" || kind === "rotation") {
    if (to !== from) return "invalid";
  } else if (kind === "relay") {
    if (to !== from) return "invalid";
    try {
      if ("primaryUrl" in o) {
        const primary = normalizeRelayUrl(o.primaryUrl || "");
        let backup = o.backupUrl || "";
        if (backup) backup = normalizeRelayUrl(backup);
        const active = o.activeRelay || "primary";
        if (active !== "primary" && active !== "backup") return "invalid";
        if (active === "backup" && !backup) return "invalid";
        s.primaryRelayUrl = primary;
        s.backupRelayUrl = backup;
        s.activeRelay = active;
      } else {
        s.primaryRelayUrl = normalizeRelayUrl(o.relayUrl || "");
        s.activeRelay = "primary";
      }
    } catch (e) { return "invalid"; }
    ensureRelayConfig(s);
    s.relayFailCount = 0;
    s.relayFirstFailAt = 0;
    s.dirty = true;
  } else if (kind === "recovery") {
    if (!to || to === from || !o.toPub) return "invalid";
    s.members = s.members.filter((m) => m.deviceId !== from);
    if (!memberById(s, to)) {
      s.members.push({ deviceId: to, name: o.toName || "Device",
        pubB64: o.toPub, addedAt: o.ts || Date.now(), lastSeen: 0, admin: false });
    }
    s.adminDeviceId = to;
  } else return "invalid";
  s.adminSeq = seq;
  s.recoverySeq = Math.max(s.recoverySeq, o.recoverySeq || 0);
  s.lastAdminChangeAt = o.ts || Date.now();
  s.lastAdminAnnouncement = JSON.stringify(o);
  ensureAdminFields(s);
  if (s.isAdmin) s.dirty = true;
  return "applied";
}
export function failoverNoteCanonical(o) {
  return "bw-failover-v1|" + (o.groupId || "") + "|" +
    (o.deviceId || "") + "|" + (o.adminSeq || 0) + "|" +
    (o.ts || 0) + "|" + (o.nonce || "") +
    (!o.alg ? "" : "|alg:" + o.alg) +
    (o.suite == null ? "" : "|suite:" + o.suite);
}
export async function makeFailoverNote(s) {
  const o = { bw: "failover1", groupId: s.groupId,
    deviceId: s.deviceId, adminSeq: s.adminSeq, ts: Date.now(),
    nonce: b64url(randomBytes(12)),
    alg: ALG_SIGNING, suite: requireSuite(s.cryptoSuite, "failover note") };
  o.sig = await ecdsaSign(s.devicePrivJwk, failoverNoteCanonical(o));
  return o;
}
// Throws UnsupportedAlgorithmError on an unknown ID;
// returns false only for a bad signature.
export async function verifyFailoverNote(pubB64, note) {
  requireAlg(note && note.alg, ALG_SIGNING, "failover note");
  requireSuite(note && note.suite, "failover note");
  return ecdsaVerify(pubB64, failoverNoteCanonical(note),
    (note && note.sig) || "");
}

// ---------- snapshot seal/open ----------
function blobAad(s, deviceId, seq) {
  return "bw-snap-v1|" + s.groupId + "|" + s.epoch + "|" + deviceId + "|" + seq;
}
export async function sealSnapshot(s, data, seq) {
  data.fromDeviceId = s.deviceId;
  data.fromDeviceName = s.deviceName;
  data.seq = seq;
  data.sentAt = Date.now();
  data.epoch = s.epoch;
  data.members = s.members.map((m) => ({ ...m }));
  data.adminSeq = s.adminSeq;
  data.adminDeviceId = s.adminDeviceId;
  data.adminAnnouncement = s.lastAdminAnnouncement;
  const json = JSON.stringify(await dataToJson(data));
  return sealEnvelope(groupKey(s), enc.encode(json),
    blobAad(s, s.deviceId, seq));
}
export async function openSnapshot(s, fromDeviceId, seq, blob) {
  const plain = await openEnvelope(groupKey(s), blob,
    blobAad(s, fromDeviceId, seq), "sync snapshot");
  return dataFromJson(JSON.parse(dec.decode(plain)));
}

// ---------- relay client ----------
export class RelayError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
export class HttpRelay {
  constructor(relayUrl) {
    this.base = String(relayUrl).trim().replace(/\/+$/, "");
  }
  async req(path, token, method, seq, body) {
    const headers = { Authorization: "Bearer " + token };
    if (seq != null) headers["X-BW-Seq"] = String(seq);
    if (body) headers["Content-Type"] = "application/octet-stream";
    let resp;
    try {
      resp = await fetch(this.base + path,
        { method, headers, body: body || undefined, cache: "no-store" });
    } catch (e) {
      throw new RelayError(0, "relay unreachable: " + e.message);
    }
    if (resp.status === 404 && method === "GET" && path.includes("/blob/")) {
      return null;
    }
    if (!resp.ok) {
      let msg = "relay HTTP " + resp.status;
      try { msg += ": " + await resp.text(); } catch (e) { /* ignore */ }
      throw new RelayError(resp.status, msg);
    }
    return resp;
  }
  async put(mid, token, slot, seq, body) {
    await this.req("/v1/mailbox/" + mid + "/blob/" + slot, token, "PUT", seq, body);
  }
  async list(mid, token) {
    let resp;
    try {
      resp = await this.req("/v1/mailbox/" + mid + "/list", token, "GET");
    } catch (e) {
      if (e.status === 404) return [];
      throw e;
    }
    const j = await resp.json();
    return j.blobs || [];
  }
  async get(mid, token, slot) {
    const resp = await this.req(
      "/v1/mailbox/" + mid + "/blob/" + slot, token, "GET");
    if (!resp) return null;
    return new Uint8Array(await resp.arrayBuffer());
  }
  async delete(mid, token, slot) {
    await this.req("/v1/mailbox/" + mid + "/blob/" + slot, token, "DELETE");
  }
}
export async function probeRelay(relayUrl) {
  try {
    const base = normalizeRelayUrl(relayUrl);
    const resp = await fetch(base + "/", { cache: "no-store" });
    const body = await resp.text();
    return resp.ok && body.includes("barcode-wallet-relay ok")
      ? "ok" : "not-relay";
  } catch (e) { return "unreachable"; }
}

// ---------- failover (member side) ----------
export const FAILOVER_MIN_FAILURES = 3;
export const FAILOVER_MIN_SPAN_MS = 2 * 60 * 60 * 1000;
export function recordRelayFailure(s, now, backupProbeOk) {
  ensureRelayConfig(s);
  if (!s.backupRelayUrl || s.activeRelay !== "primary" || !backupProbeOk) {
    return false;
  }
  if (s.relayFailCount === 0 || s.relayFirstFailAt === 0) {
    s.relayFirstFailAt = now;
    s.relayFailCount = 1;
  } else s.relayFailCount += 1;
  s.primaryHealth = "fail";
  return s.relayFailCount >= FAILOVER_MIN_FAILURES &&
    now - s.relayFirstFailAt >= FAILOVER_MIN_SPAN_MS;
}
export function recordRelaySuccess(s) {
  ensureRelayConfig(s);
  s.relayFailCount = 0;
  s.relayFirstFailAt = 0;
  if (s.activeRelay === "primary") s.primaryHealth = "ok";
  else { s.backupHealth = "ok"; s.backupHealthAt = Date.now(); }
}
export function performMemberFailover(s) {
  ensureRelayConfig(s);
  if (!s.backupRelayUrl || s.activeRelay !== "primary") return false;
  // PWA is member-only: admin failover signing stays on
  // Android. If this device were somehow admin, still
  // switch locally and note it; Android admin heals.
  s.lastFailoverAt = Date.now();
  s.primaryHealth = "fail";
  s.activeRelay = "backup";
  ensureRelayConfig(s);
  s.failoverNotePending = true;
  s.relayFailCount = 0;
  s.relayFirstFailAt = 0;
  s.dirty = true;
  return true;
}
async function fetchAdminAnnouncement(s, relay, mid, token, keyRaw) {
  let blob;
  try { blob = await relay.get(mid, token, "admin"); }
  catch (e) { if (e.status === 404) return ""; throw e; }
  if (!blob) return "";
  try {
    const plain = await openEnvelope(keyRaw, blob,
      "bw-admin-v1|" + s.groupId, "admin announcement");
    return await applyAdminAnnouncement(s, JSON.parse(dec.decode(plain)));
  } catch (e) {
    return e.unsupportedAlgorithm ? "unsupported-algorithm" : "invalid";
  }
}
export async function crossCheck(s, otherRelay) {
  const r = { reachable: false, announcementApplied: false,
    relayChanged: false, relayFrom: "", relayTo: "",
    memberNotes: 0, newestNoteAt: 0, unsupportedAlgorithm: "" };
  ensureRelayConfig(s);
  if (!inGroup(s) || !s.backupRelayUrl) return r;
  const from = s.relayUrl;
  try {
    const keyRaw = groupKey(s);
    const mid = await mailboxId(keyRaw, s.groupId);
    const token = await relayToken(keyRaw, s.groupId);
    const ann = await fetchAdminAnnouncement(s, otherRelay, mid, token, keyRaw);
    r.reachable = true;
    if (ann === "applied") { r.announcementApplied = true; s.dirty = true; }
    if (ann === "unsupported-algorithm") {
      r.unsupportedAlgorithm =
        "An admin announcement uses an unsupported algorithm — update the app";
    }
    try {
      for (const b of await otherRelay.list(mid, token)) {
        if (!b.slot.startsWith("failover-")) continue;
        const devId = b.slot.substring(9);
        const m = memberById(s, devId);
        if (!m) continue;
        const blob = await otherRelay.get(mid, token, b.slot);
        if (!blob) continue;
        try {
          const o = JSON.parse(dec.decode(await openEnvelope(
            keyRaw, blob, "bw-failover-v1|" + s.groupId,
            "failover note")));
          if (o.groupId !== s.groupId || o.deviceId !== devId) continue;
          if (!await verifyFailoverNote(m.pubB64, o)) continue;
          r.memberNotes++;
          r.newestNoteAt = Math.max(r.newestNoteAt, o.ts || 0);
        } catch (e) {
          if (e.unsupportedAlgorithm && !r.unsupportedAlgorithm) {
            r.unsupportedAlgorithm = e.message;
          }
          /* otherwise ignore bad note */
        }
      }
    } catch (e) { /* listing failed: admin result stands */ }
  } catch (e) { r.reachable = false; }
  if (s.relayUrl !== from) {
    r.relayChanged = true; r.relayFrom = from; r.relayTo = s.relayUrl;
  }
  return r;
}

// ---------- image blob sync ----------
// Collect every referenced image: sha -> {ref, bytes|null,
// fill(bytes)}. Mirrors SyncImages.collect.
export async function collectImageRefs(data) {
  const map = new Map();
  const add = (ref, bytes, fill) => {
    if (!ref) return;
    let e = map.get(ref.sha);
    if (!e) { e = { ref, bytes: null, fills: [] }; map.set(ref.sha, e); }
    if (bytes && bytes.length && !e.bytes) e.bytes = bytes;
    if (fill) e.fills.push(fill);
  };
  for (const it of data.items) {
    const ref = await ensureItemRef(it);
    add(ref, unb64std(it.imageB64), (bytes) => {
      it.imageB64 = b64std(bytes);
    });
  }
  for (const t of data.tags) {
    const ref = await ensureTagRef(t);
    add(ref, unb64std(t.logoB64), (bytes) => {
      t.logoB64 = b64std(bytes);
    });
  }
  for (const [name, b64] of Object.entries(data.pendingIcons)) {
    const bytes = unb64std(b64);
    if (bytes) add(await refForBytes(bytes), bytes, null);
  }
  for (const [name, encRef] of Object.entries(data.pendingIconRefs)) {
    const ref = refDecode(encRef);
    add(ref, null, (bytes) => {
      data.pendingIcons[name] = b64std(bytes);
      delete data.pendingIconRefs[name];
    });
  }
  return map;
}
async function syncImages(s, data, relay, mid, token, keyRaw, blobs, res, progress) {
  const refs = await collectImageRefs(data);
  const present = new Map(blobs.map((b) => [b.slot, b]));
  let pendingDownBytes = 0, pendingDown = 0;
  const plan = [];
  for (const e of refs.values()) {
    const slots = [];
    for (let i = 0; i < e.ref.chunks; i++) {
      slots.push(await imageSlot(keyRaw, s.groupId, s.epoch, e.ref, i));
    }
    plan.push({ e, slots });
    if (!e.bytes) {
      pendingDown++;
      pendingDownBytes += e.ref.size;
    }
  }
  res.pendingDownloads = pendingDown;
  res.imageBlobsTotal = refs.size;
  let downloadAllowed = true;
  if (pendingDownBytes > 50 * 1024 * 1024 && progress &&
      progress.confirmLargeTransfer) {
    downloadAllowed = await progress.confirmLargeTransfer(
      pendingDownBytes, pendingDown, 0);
  }
  let done = 0;
  for (const { e, slots } of plan) {
    try {
      if (e.bytes) {
        // Upload missing chunks once; refresh old blobs
        // (90-day TTL) when relay copy is >30 days old.
        for (let i = 0; i < e.ref.chunks; i++) {
          const cur = present.get(slots[i]);
          const stale = cur && cur.updated > 0 &&
            Date.now() - cur.updated > 30 * 24 * 3600 * 1000;
          if (!cur || stale) {
            const sealed = await sealImageChunk(keyRaw, s.groupId,
              s.epoch, e.ref, i, chunkSlice(e.bytes, e.ref, i));
            await relay.put(mid, token, slots[i], 1, sealed);
            res.imagesUploaded++;
            res.imageBytesUploaded += sealed.length;
          }
        }
      } else if (downloadAllowed) {
        const parts = [];
        let ok = true;
        for (let i = 0; i < e.ref.chunks; i++) {
          const blob = await relay.get(mid, token, slots[i]);
          if (!blob) { ok = false; break; }
          res.bytesDown += blob.length;
          parts.push(await openImageChunk(keyRaw, s.groupId,
            s.epoch, e.ref, i, blob));
        }
        if (ok) {
          const bytes = concat(...parts);
          if (await verifyImage(bytes, e.ref)) {
            for (const fill of e.fills) fill(bytes);
            res.imagesDownloaded++;
            res.imageBytesDownloaded += bytes.length;
            res.pendingDownloads--;
            if (progress && progress.onImageDownloaded) {
              await progress.onImageDownloaded(data, ++done,
                pendingDown, res.imageBytesDownloaded, pendingDownBytes);
            }
          }
        }
      }
    } catch (err) {
      if (err.unsupportedAlgorithm) {
        // Unknown AEAD ID: clear message, not "pending".
        res.unsupportedAlgorithm = err.message;
        res.imageStatus = err.message;
      } else {
        // Missing/corrupt chunk never fails sync; retry
        // next round. Codes stay usable.
        res.imageStatus = "some original images pending";
      }
    }
  }
  if (res.pendingDownloads > 0 && !res.imageStatus) {
    res.imageStatus = res.pendingDownloads + " original image(s) pending";
  }
}

// ---------- one sync round (member) ----------
export async function syncOnce(s, data, relay, progress) {
  const res = { published: false, epochChanged: false, peersSeen: 0,
    status: "", adminChanged: false, adminNote: "",
    relayChanged: false, relayFrom: "", relayTo: "",
    snapshotBytes: 0, bytesUp: 0, bytesDown: 0,
    imageBlobsTotal: 0, imagesUploaded: 0, imageBytesUploaded: 0,
    imagesDownloaded: 0, imageBytesDownloaded: 0,
    pendingDownloads: 0, imageStatus: "", report: null,
    removed: false, unsupportedAlgorithm: "" };
  if (!s.enabled || !inGroup(s)) { res.status = "Sync off"; return res; }
  ensureAdminFields(s);
  ensureRelayConfig(s);
  const startRelayUrl = s.relayUrl;
  data.adminDeviceId = s.adminDeviceId;
  data.adminSeq = s.adminSeq;

  if (s.failoverNotePending && s.activeRelay === "backup") {
    try {
      const note = await makeFailoverNote(s);
      const keyRaw = groupKey(s);
      const mid = await mailboxId(keyRaw, s.groupId);
      const token = await relayToken(keyRaw, s.groupId);
      const sealed = await sealEnvelope(keyRaw,
        enc.encode(JSON.stringify(note)),
        "bw-failover-v1|" + s.groupId);
      await relay.put(mid, token, "failover-" + s.deviceId, s.adminSeq, sealed);
      s.failoverNotePending = false;
    } catch (e) { /* stays pending */ }
  }

  let keyRaw = groupKey(s);
  let mid = await mailboxId(keyRaw, s.groupId);
  let token = await relayToken(keyRaw, s.groupId);

  const annResult = await fetchAdminAnnouncement(s, relay, mid, token, keyRaw);
  if (annResult === "unsupported-algorithm") {
    res.unsupportedAlgorithm =
      "An admin announcement uses an unsupported algorithm — update the app";
  }
  if (annResult === "applied") {
    res.adminChanged = true;
    res.adminNote = s.relayUrl !== startRelayUrl
      ? "Relay changed" : "Group admin changed";
    s.dirty = true;
    data.adminDeviceId = s.adminDeviceId;
    data.adminSeq = s.adminSeq;
  }

  // Epoch rotation pickup.
  let keyBlob = null;
  try { keyBlob = await relay.get(mid, token, "key-" + s.deviceId); }
  catch (e) { if (e.status !== 404) throw e; }
  if (keyBlob) {
    try {
      const wrapped = JSON.parse(dec.decode(keyBlob));
      const bundle = await unwrapJsonForMember(
        s.devicePrivJwk, s.devicePubB64, wrapped);
      if (bundle.epoch > s.epoch && bundle.groupId === s.groupId) {
        const bAnn = bundle.adminAnnouncement || "";
        if (bAnn) {
          const annObj = JSON.parse(bAnn);
          if ((annObj.adminSeq || 0) > s.adminSeq) {
            const r = await applyAdminAnnouncement(s, annObj);
            if (r === "unsupported-algorithm") {
              throw new UnsupportedAlgorithmError(
                "An admin announcement uses an unsupported " +
                "algorithm — update the app");
            }
            if (r !== "applied") throw new Error("unverified rotation");
            res.adminChanged = true;
          } else if (bAnn !== s.lastAdminAnnouncement) {
            throw new Error("stale rotation bundle");
          }
        }
        applyBundle(s, bundle);
        res.epochChanged = true;
        keyRaw = groupKey(s);
        mid = await mailboxId(keyRaw, s.groupId);
        token = await relayToken(keyRaw, s.groupId);
        s.dirty = true;
        data.adminDeviceId = s.adminDeviceId;
        data.adminSeq = s.adminSeq;
      }
    } catch (e) {
      if (e.unsupportedAlgorithm) {
        res.unsupportedAlgorithm = e.message;
      }
      /* otherwise not for me / stale / corrupt: ignore */
    }
  }

  const blobs = await relay.list(mid, token);
  let mergedChange = false;
  const agg = { itemsAdded: 0, itemsUpdated: 0, itemsPurged: 0,
    spendsAdded: 0, duplicateBarcodes: [] };
  for (const b of blobs) {
    if (b.slot.startsWith("key-") || b.slot.startsWith("img-") ||
        b.slot.startsWith("test-") || b.slot.startsWith("failover-") ||
        b.slot === "admin") continue;
    const m = memberById(s, b.slot);
    if (m) m.lastSeen = Math.max(m.lastSeen, b.updated || 0);
    if (b.slot === s.deviceId) continue;
    res.peersSeen++;
    const seen = s.seenSeq[b.slot] || 0;
    if (b.seq <= seen) continue;
    const blob = await relay.get(mid, token, b.slot);
    if (!blob) continue;
    res.bytesDown += blob.length;
    let remote;
    try { remote = await openSnapshot(s, b.slot, b.seq, blob); }
    catch (e) {
      if (e.unsupportedAlgorithm && !res.unsupportedAlgorithm) {
        res.unsupportedAlgorithm = e.message;
      }
      continue; // seenSeq not advanced: retried after update
    }
    if (remote.epoch !== s.epoch) continue;

    if (remote.adminAnnouncement && remote.adminSeq > s.adminSeq) {
      try {
        const r = await applyAdminAnnouncement(
          s, JSON.parse(remote.adminAnnouncement));
        if (r === "unsupported-algorithm" &&
            !res.unsupportedAlgorithm) {
          res.unsupportedAlgorithm =
            "An admin announcement uses an unsupported " +
            "algorithm — update the app";
        }
        if (r === "applied") {
          res.adminChanged = true;
          res.adminNote = s.relayUrl !== startRelayUrl
            ? "Relay changed" : "Group admin changed";
          data.adminDeviceId = s.adminDeviceId;
          data.adminSeq = s.adminSeq;
        }
      } catch (e) { /* ignore */ }
    } else if (remote.adminAnnouncement &&
        remote.adminSeq === s.adminSeq &&
        !s.lastAdminAnnouncement && b.slot === s.adminDeviceId) {
      try {
        const ann = JSON.parse(remote.adminAnnouncement);
        requireAlg(ann.alg, ALG_SIGNING, "admin announcement");
        requireSuite(ann.suite, "admin announcement");
        const signer = memberById(s, s.adminDeviceId);
        if (signer && ann.groupId === s.groupId &&
            ann.adminSeq === s.adminSeq &&
            ann.from === s.adminDeviceId &&
            await ecdsaVerify(signer.pubB64,
              announcementCanonical(ann), ann.sig || "")) {
          s.lastAdminAnnouncement = remote.adminAnnouncement;
          s.recoverySeq = Math.max(s.recoverySeq, ann.recoverySeq || 0);
        }
      } catch (e) {
        if (e.unsupportedAlgorithm && !res.unsupportedAlgorithm) {
          res.unsupportedAlgorithm = e.message;
        }
        /* otherwise ignore */
      }
    }

    const sender = memberById(s, b.slot);
    const rosterHasMe = remote.members.some(
      (mm) => mm.deviceId === s.deviceId);
    const staleRoster = !rosterHasMe && s.joinedAt > 0 &&
      (!remote.sentAt || remote.sentAt < s.joinedAt);
    if (sender && sender.admin && b.slot === s.adminDeviceId &&
        remote.adminSeq >= s.adminSeq && remote.members.length &&
        !staleRoster) {
      const seenAt = new Map(s.members.map((mm) => [mm.deviceId, mm.lastSeen]));
      s.members = remote.members.map((mm) => ({ ...mm,
        lastSeen: Math.max(mm.lastSeen, seenAt.get(mm.deviceId) || 0) }));
      if (!memberById(s, s.deviceId)) {
        s.enabled = false;
        s.lastStatus = "Removed from group by admin";
        res.status = s.lastStatus;
        res.removed = true;
        if (s.relayUrl !== startRelayUrl) {
          res.relayChanged = true;
          res.relayFrom = startRelayUrl;
          res.relayTo = s.relayUrl;
        }
        return res;
      }
    }

    const r = await mergeData(data, remote);
    agg.itemsAdded += r.itemsAdded;
    agg.itemsUpdated += r.itemsUpdated;
    agg.itemsPurged += r.itemsPurged;
    agg.spendsAdded += r.spendsAdded;
    for (const d of r.duplicateBarcodes) {
      if (!agg.duplicateBarcodes.includes(d)) agg.duplicateBarcodes.push(d);
    }
    if (r.changed()) mergedChange = true;
    s.seenSeq[b.slot] = b.seq;
  }
  res.report = agg;
  if (progress && progress.onSnapshotMerged) {
    await progress.onSnapshotMerged(data);
  }

  await syncImages(s, data, relay, mid, token, keyRaw, blobs, res, progress);

  const minePresent = blobs.some((b) => b.slot === s.deviceId);
  if (s.dirty || mergedChange || res.epochChanged || !minePresent) {
    const seq = s.mySeq + 1;
    const blob = await sealSnapshot(s, data, seq);
    if (blob.length > 20 * 1024 * 1024) {
      throw new RelayError(413, "Wallet snapshot over 20MB relay limit");
    }
    await relay.put(mid, token, s.deviceId, seq, blob);
    res.snapshotBytes = blob.length;
    res.bytesUp += blob.length;
    s.mySeq = seq;
    s.dirty = false;
    res.published = true;
  }
  if (s.relayUrl !== startRelayUrl) {
    res.relayChanged = true;
    res.relayFrom = startRelayUrl;
    res.relayTo = s.relayUrl;
  }
  s.lastSyncAt = Date.now();
  recordRelaySuccess(s);
  const parts = [];
  if (agg.itemsAdded) parts.push(agg.itemsAdded + " new code(s)");
  if (agg.itemsUpdated) parts.push(agg.itemsUpdated + " updated");
  if (agg.itemsPurged) parts.push(agg.itemsPurged + " purged");
  if (agg.spendsAdded) parts.push(agg.spendsAdded + " spend(s)");
  if (agg.duplicateBarcodes.length) {
    parts.push(agg.duplicateBarcodes.length + " duplicate barcode(s) to check");
  }
  res.status = parts.length ? parts.join(", ") : "Already up to date";
  if (res.unsupportedAlgorithm) {
    res.status += " · " + res.unsupportedAlgorithm;
  } else if (res.imageStatus) res.status += " · " + res.imageStatus;
  s.lastStatus = res.status;
  return res;
}

// ---------- admin-signed PWA updates (v0.2) ----------
// v0.3: manifest, signature file and rotation statement
// carry explicit algorithm IDs (hashAlg / sigAlg / alg /
// suite). Legacy forms without IDs mean suite 1 and are
// still accepted; unknown IDs are refused with an
// "update the app" reason. Note a v0.2 phone rejects a
// v0.3 manifest as non-canonical (fail-closed), so v0.3
// itself is a reinstall/reset bootstrap — see README.
// The group admin's Android phone holds an EC P-256
// signing key. Each PWA release has a canonical manifest
// listing every deployed file with SHA-256 + size; the
// admin signs "BWSIG1\n" + canonical manifest bytes
// (ECDSA-SHA256, raw r||s signature). The PWA pins the
// admin public key (BWPUB1 code, stored in the encrypted
// vault, never synced) and refuses unsigned, downgrade
// or hash-mismatched updates. Key rotation is a statement
// signed by the old key ("BWROT1\n" + canonical statement).
// Shared spec with the Android signer — formats must match
// byte for byte.
export const RELEASE_APP = "barcode-wallet-pwa";
const MANIFEST_REQUIRED = ["index.html", "app.js", "core.js",
  "sw.js", "version.json"];
const MANIFEST_RESERVED = ["release-manifest.json",
  "release-signature.json", "bw-update-meta.json"];
const MANIFEST_MAX_FILES = 200;
const MANIFEST_MAX_FILE = 10 * 1024 * 1024;
const MANIFEST_MAX_TOTAL = 25 * 1024 * 1024;

// Fingerprint words from the first 4 bytes of a SHA-256
// digest, same WORDS list as Android SyncCrypto (the list
// above is its first 256 entries — all a byte index can
// reach; verified identical).
export function fingerprintWordsFromDigest(digestBytes) {
  return [0, 1, 2, 3].map((i) => WORDS[digestBytes[i] & 0xff]).join(" ");
}
export function manifestHashWords(manifestSha256Hex) {
  const b = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    b[i] = parseInt(manifestSha256Hex.substr(i * 2, 2), 16);
  }
  return fingerprintWordsFromDigest(b);
}

// --- pinned admin public key (BWPUB1) ---
export function bwpubCode(raw65) {
  if (!raw65 || raw65.length !== 65 || raw65[0] !== 0x04) {
    throw new Error("unexpected raw public key");
  }
  return "BWPUB1." + b64url(raw65);
}
export function parseBwpub(code) {
  const s = String(code || "").replace(/\s/g, "");
  if (!s.startsWith("BWPUB1.")) {
    throw new Error("Not an admin public key code (BWPUB1.…)");
  }
  const body = s.substring(7);
  if (!/^[A-Za-z0-9_-]+$/.test(body)) {
    throw new Error("Admin key code has invalid characters");
  }
  let raw;
  try { raw = unb64url(body); }
  catch (e) { throw new Error("Admin key code is not valid base64url"); }
  if (raw.length !== 65 || raw[0] !== 0x04) {
    throw new Error("Admin key code is the wrong length");
  }
  return raw;
}
// Parse alone does not prove the point is on the curve;
// importKey rejects invalid points.
export async function validatePinnedKey(raw65) {
  try {
    await subtle.importKey("raw", raw65,
      { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return true;
  } catch (e) { return false; }
}
export async function keyFingerprintWords(raw65) {
  const h = new Uint8Array(await subtle.digest("SHA-256", raw65));
  return fingerprintWordsFromDigest(h);
}
export async function keyFingerprintHash(raw65) {
  return (await sha256Hex(raw65)).substring(0, 12);
}
export async function keyFingerprint(raw65) {
  const hex = await sha256Hex(raw65);
  const digest = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    digest[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return { words: fingerprintWordsFromDigest(digest),
    hash: hex.substring(0, 12), sha256: hex };
}

// --- release manifest ---
function validateManifestObject(m) {
  if (!m || typeof m !== "object" || Array.isArray(m)) {
    throw new Error("manifest is not an object");
  }
  if (m.app !== RELEASE_APP) throw new Error("manifest app mismatch");
  if (!Number.isInteger(m.version) || m.version < 1 ||
      m.version > 1000000) {
    throw new Error("manifest version invalid");
  }
  if (typeof m.versionName !== "string" ||
      !/^[0-9A-Za-z][0-9A-Za-z.\-+]{0,31}$/.test(m.versionName)) {
    throw new Error("manifest versionName invalid");
  }
  requireAlg(m.hashAlg, ALG_HASH, "release manifest hash");
  requireAlg(m.sigAlg, ALG_SIGNING, "release manifest signature");
  requireSuite(m.suite, "release manifest");
  if (!Array.isArray(m.files) || m.files.length < 1 ||
      m.files.length > MANIFEST_MAX_FILES) {
    throw new Error("manifest file list invalid");
  }
  const seen = new Set();
  let total = 0;
  for (const f of m.files) {
    if (!f || typeof f !== "object") throw new Error("manifest file entry invalid");
    const p = f.path;
    if (typeof p !== "string" || !p || p.length > 200 ||
        p.startsWith("/") || p.startsWith("./") ||
        p.includes("\\") || p.includes("?") || p.includes("#") ||
        !/^[A-Za-z0-9._\-]+(\/[A-Za-z0-9._\-]+)*$/.test(p) ||
        p.split("/").some((seg) => seg === "." || seg === ".." ||
          seg.startsWith("."))) {
      throw new Error("manifest path invalid: " + p);
    }
    if (MANIFEST_RESERVED.includes(p)) {
      throw new Error("manifest path reserved: " + p);
    }
    if (seen.has(p)) throw new Error("manifest path duplicated: " + p);
    seen.add(p);
    if (typeof f.sha256 !== "string" ||
        !/^[0-9a-f]{64}$/.test(f.sha256)) {
      throw new Error("manifest sha256 invalid for " + p);
    }
    if (!Number.isInteger(f.size) || f.size < 0 ||
        f.size > MANIFEST_MAX_FILE) {
      throw new Error("manifest size invalid for " + p);
    }
    total += f.size;
  }
  if (total > MANIFEST_MAX_TOTAL) throw new Error("manifest total size too large");
  for (const req of MANIFEST_REQUIRED) {
    if (!seen.has(req)) throw new Error("manifest missing required file: " + req);
  }
  return m;
}
// Canonical JSON: no spaces, exact key order app,
// files[{path,sha256,size} sorted by path], then the
// algorithm IDs when present (hashAlg, sigAlg, suite),
// then version, versionName. A legacy manifest without
// IDs canonicalises to the pre-v0.3 byte form, so old
// signed manifests still verify. release-manifest.json
// on the host must be exactly these bytes.
export function canonicalManifest(m) {
  validateManifestObject(m);
  const files = [...m.files].sort((a, b) =>
    a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  return "{\"app\":" + JSON.stringify(m.app) + ",\"files\":[" +
    files.map((f) => "{\"path\":" + JSON.stringify(f.path) +
      ",\"sha256\":" + JSON.stringify(f.sha256) +
      ",\"size\":" + f.size + "}").join(",") + "]" +
    (m.hashAlg == null ? "" :
      ",\"hashAlg\":" + JSON.stringify(m.hashAlg)) +
    (m.sigAlg == null ? "" :
      ",\"sigAlg\":" + JSON.stringify(m.sigAlg)) +
    (m.suite == null ? "" : ",\"suite\":" + m.suite) +
    ",\"version\":" + m.version +
    ",\"versionName\":" + JSON.stringify(m.versionName) + "}";
}
export function parseManifest(bytesOrText) {
  const text = typeof bytesOrText === "string"
    ? bytesOrText : dec.decode(bytesOrText);
  let m;
  try { m = JSON.parse(text); }
  catch (e) { throw new Error("manifest is not valid JSON"); }
  validateManifestObject(m);
  if (canonicalManifest(m) !== text) {
    throw new Error("manifest is not in canonical form");
  }
  // Normalise file order for callers.
  m.files = [...m.files].sort((a, b) =>
    a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  return m;
}
function asBytes(x) {
  if (x instanceof Uint8Array) return x;
  if (x instanceof ArrayBuffer) return new Uint8Array(x);
  throw new Error("expected bytes");
}
async function verifyEcdsaRaw(pinnedRaw65, signedBytes, sigRaw) {
  const key = await subtle.importKey("raw", pinnedRaw65,
    { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  return subtle.verify({ name: "ECDSA", hash: "SHA-256" },
    key, sigRaw, signedBytes);
}
function decodeSignature(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
  try {
    const raw = unb64url(s);
    return raw.length === 64 ? raw : null;
  } catch (e) { return null; }
}
// Verify release-signature.json against the pinned key
// and the exact manifest bytes fetched. Returns
// {ok, reason, manifest?}; never throws for bad input.
export async function verifyReleaseSignature(pinnedRaw65,
    manifestBytes, signatureObj) {
  const bad = (reason) => ({ ok: false, reason });
  try {
    if (!pinnedRaw65 || pinnedRaw65.length !== 65 ||
        pinnedRaw65[0] !== 0x04) {
      return bad("no pinned admin key");
    }
    const bytes = asBytes(manifestBytes);
    if (!signatureObj || typeof signatureObj !== "object") {
      return bad("update is unsigned (no signature file)");
    }
    if (signatureObj.app !== RELEASE_APP) {
      return bad("signature app mismatch");
    }
    try {
      requireAlg(signatureObj.alg, ALG_SIGNING, "release signature");
      requireAlg(signatureObj.hashAlg, ALG_HASH,
        "release signature hash");
      requireSuite(signatureObj.suite, "release signature");
    } catch (e) { return bad(e.message); }
    if (!Number.isInteger(signatureObj.version) ||
        typeof signatureObj.versionName !== "string") {
      return bad("signature version invalid");
    }
    if (typeof signatureObj.manifestSha256 !== "string" ||
        !/^[0-9a-f]{64}$/.test(signatureObj.manifestSha256)) {
      return bad("signature manifest hash invalid");
    }
    const sig = decodeSignature(signatureObj.signature);
    if (!sig) return bad("signature value invalid");
    const fp = await keyFingerprintHash(pinnedRaw65);
    if (signatureObj.keyFingerprint !== fp) {
      return bad("signed by a different key than the pinned admin key");
    }
    const manifestSha256 = await sha256Hex(bytes);
    if (manifestSha256 !== signatureObj.manifestSha256) {
      return bad("manifest hash does not match signature file");
    }
    let manifest;
    try { manifest = parseManifest(bytes); }
    catch (e) { return bad(e.message); }
    if (manifest.version !== signatureObj.version ||
        manifest.versionName !== signatureObj.versionName) {
      return bad("manifest version does not match signature file");
    }
    if ((manifest.sigAlg && signatureObj.alg &&
        manifest.sigAlg !== signatureObj.alg) ||
        (manifest.hashAlg && signatureObj.hashAlg &&
        manifest.hashAlg !== signatureObj.hashAlg) ||
        (manifest.suite != null && signatureObj.suite != null &&
        manifest.suite !== signatureObj.suite)) {
      return bad("manifest algorithm IDs do not match signature file");
    }
    const signed = concat(enc.encode("BWSIG1\n"), bytes);
    const ok = await verifyEcdsaRaw(pinnedRaw65, signed, sig);
    if (!ok) return bad("signature does not verify under the pinned admin key");
    return { ok: true, reason: "signature verified", manifest,
      manifestSha256 };
  } catch (e) {
    return bad("signature check failed: " + e.message);
  }
}
// Check one fetched file against its manifest entry.
export async function verifyFileBytes(entry, bytes) {
  try {
    requireAlg(entry && entry.hashAlg, ALG_HASH, "release file hash");
  } catch (e) {
    return { path: entry && entry.path, ok: false, reason: e.message };
  }
  const b = asBytes(bytes);
  if (b.length !== entry.size) {
    return { path: entry.path, ok: false,
      reason: "size " + b.length + " != manifest " + entry.size };
  }
  const h = await sha256Hex(b);
  if (h !== entry.sha256) {
    return { path: entry.path, ok: false, reason: "sha256 mismatch" };
  }
  return { path: entry.path, ok: true, reason: "ok" };
}
// Final accept/refuse decision. verification =
// {signature: verifyReleaseSignature result | null,
//  files: [verifyFileBytes results] | null}.
export function updateDecision(installedVersionInt, manifest,
    verification) {
  const refuse = (reason) => ({ accept: false, reason });
  if (!manifest) return refuse("no update manifest");
  if (!Number.isInteger(installedVersionInt)) {
    return refuse("installed version unknown");
  }
  if (manifest.version === installedVersionInt) {
    return refuse("already on version " + manifest.versionName);
  }
  if (manifest.version < installedVersionInt) {
    return refuse("refusing downgrade to version " +
      manifest.versionName + " (installed is newer)");
  }
  if (!verification || !verification.signature) {
    return refuse("unsigned update refused");
  }
  if (!verification.signature.ok) {
    return refuse("signature check failed: " +
      verification.signature.reason);
  }
  if (!verification.files) return refuse("update files not verified yet");
  const byPath = new Map(verification.files.map((f) => [f.path, f]));
  for (const entry of manifest.files) {
    const r = byPath.get(entry.path);
    if (!r) return refuse("file not checked: " + entry.path);
    if (!r.ok) {
      return refuse("file check failed: " + entry.path +
        " (" + r.reason + ")");
    }
  }
  return { accept: true, reason: "signed update verified" };
}

// --- key rotation ---
// Canonical rotation statement. Algorithm IDs, when
// present, sit in alphabetical key position (alg,
// hashAlg, suite); a legacy statement without IDs
// canonicalises to the pre-v0.3 byte form.
export function canonicalRotationStatement(stmt) {
  return "{" +
    (stmt.alg == null ? "" :
      "\"alg\":" + JSON.stringify(stmt.alg) + ",") +
    "\"app\":" + JSON.stringify(stmt.app) +
    (stmt.hashAlg == null ? "" :
      ",\"hashAlg\":" + JSON.stringify(stmt.hashAlg)) +
    ",\"newKey\":" + JSON.stringify(stmt.newKey) +
    ",\"oldKeyFingerprint\":" +
      JSON.stringify(stmt.oldKeyFingerprint) +
    (stmt.suite == null ? "" : ",\"suite\":" + stmt.suite) +
    ",\"type\":" + JSON.stringify(stmt.type) +
    ",\"version\":" + stmt.version + "}";
}
// rotationObj = {statement:{...}, signature:"<b64url>"}.
// The statement must name the pinned key's fingerprint
// and be signed by the pinned (old) key.
export async function verifyRotation(pinnedRaw65, rotationObj) {
  const bad = (reason) => ({ ok: false, reason });
  try {
    if (!pinnedRaw65 || pinnedRaw65.length !== 65 ||
        pinnedRaw65[0] !== 0x04) {
      return bad("no pinned admin key");
    }
    if (!rotationObj || typeof rotationObj !== "object" ||
        !rotationObj.statement ||
        typeof rotationObj.statement !== "object") {
      return bad("rotation file invalid");
    }
    const stmt = rotationObj.statement;
    if (stmt.app !== RELEASE_APP || stmt.type !== "key-rotation" ||
        stmt.version !== 1) {
      return bad("rotation statement invalid");
    }
    try {
      requireAlg(stmt.alg, ALG_SIGNING, "key rotation");
      requireAlg(stmt.hashAlg, ALG_HASH, "key rotation hash");
      requireSuite(stmt.suite, "key rotation");
      requireAlg(rotationObj.alg, ALG_SIGNING, "key rotation");
    } catch (e) { return bad(e.message); }
    const fp = await keyFingerprintHash(pinnedRaw65);
    if (stmt.oldKeyFingerprint !== fp) {
      return bad("rotation is for a different old key than the pinned key");
    }
    let newRaw65;
    try { newRaw65 = parseBwpub(stmt.newKey); }
    catch (e) { return bad("rotation new key invalid: " + e.message); }
    if (timingSafeEqual(newRaw65, pinnedRaw65)) {
      return bad("rotation new key is the same as the pinned key");
    }
    if (!await validatePinnedKey(newRaw65)) {
      return bad("rotation new key is not a valid P-256 point");
    }
    const sig = decodeSignature(rotationObj.signature);
    if (!sig) return bad("rotation signature value invalid");
    const signed = concat(enc.encode("BWROT1\n"),
      enc.encode(canonicalRotationStatement(stmt)));
    const ok = await verifyEcdsaRaw(pinnedRaw65, signed, sig);
    if (!ok) {
      return bad("rotation signature does not verify under the pinned key");
    }
    return { ok: true, reason: "rotation verified",
      newRaw65, newCode: bwpubCode(newRaw65) };
  } catch (e) {
    return bad("rotation check failed: " + e.message);
  }
}

// ---------- PWA vault + pinned key (IndexedDB) ----------
// IndexedDB holds "meta" {salt, crypto:{suite,kdf,aead,
// hash}} beside the sealed "vault" blob, so the IDs are
// readable before decryption. The plaintext state JSON
// repeats the same crypto block. Legacy meta without a
// crypto block means suite 1 and is upgraded on unlock.
export const VAULT_AAD = "bw-pwa-vault-v1";
export const VAULT_ITERATIONS = 310000;
export function vaultCrypto() {
  return { suite: 1, kdf: ALG_KDF, aead: ALG_AEAD, hash: ALG_HASH };
}
export function validateVaultCrypto(crypto) {
  if (!crypto) return vaultCrypto();
  return {
    suite: requireSuite(crypto.suite, "wallet vault"),
    kdf: requireAlg(crypto.kdf, ALG_KDF, "wallet vault KDF"),
    aead: requireAlg(crypto.aead, ALG_AEAD, "wallet vault"),
    hash: requireAlg(crypto.hash, ALG_HASH, "wallet vault hash"),
  };
}
export function vaultMeta(saltB64) {
  return { salt: saltB64, crypto: vaultCrypto() };
}
export function validateVaultMeta(meta) {
  if (!meta || !meta.salt) throw new Error("wallet vault meta missing");
  return { salt: meta.salt,
    crypto: validateVaultCrypto(meta.crypto),
    legacy: !meta.crypto };
}
export async function derivePassphraseKey(passphrase, salt, crypto) {
  validateVaultCrypto(crypto);
  return pbkdf2(passphrase, salt, VAULT_ITERATIONS, 256);
}
// Pinned admin update-signing key record, stored only
// inside the encrypted vault. BWPUB1 itself names a
// suite-1 ECDSA-P256-SHA256 key; the record says so
// explicitly. Legacy records gain the IDs on next save.
export function pinnedKeyRecord(code, pinnedAt) {
  parseBwpub(code);
  return { code, pinnedAt: pinnedAt || 0,
    alg: ALG_SIGNING, hashAlg: ALG_HASH, suite: 1 };
}
export function validatePinnedKeyRecord(record) {
  if (!record || !record.code) return null;
  const alg = requireAlg(record.alg, ALG_SIGNING, "pinned admin key");
  const hashAlg = requireAlg(record.hashAlg, ALG_HASH,
    "pinned admin key hash");
  const suite = requireSuite(record.suite, "pinned admin key");
  parseBwpub(record.code);
  return { code: record.code, pinnedAt: record.pinnedAt || 0,
    alg, hashAlg, suite };
}

// ---------- undo bar / Back precedence (v0.4 UX) ----------
// Pure UI rules, kept here so the Node suite can test
// them without a DOM. The undo bar lives exactly
// UNDO_MS everywhere it appears. Browser Back
// (popstate) always dismisses it immediately; with no
// dialog/PIN pad open the same Back press also
// navigates. A dialog or PIN pad takes precedence:
// Back closes it and does not navigate that press
// (the undo bar still goes away).
export const UNDO_MS = 4000;
export function backAction(state) {
  const modalOpen = !!(state && state.modalOpen);
  const undoOpen = !!(state && state.undoOpen);
  return {
    closeModal: modalOpen,
    dismissUndo: undoOpen,
    navigate: !modalOpen,
  };
}
