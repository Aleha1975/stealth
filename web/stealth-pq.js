/* Loophole "pq/v1": quantum-private stealth payments (hybrid secp256k1 ECDH + ML-KEM-768, FIPS 203). Keys never leave the device.
   Why: in scheme 1 everything a future quantum computer needs to link a payment to its receiver is public forever (the
   meta-address P_view and every announcement's P_eph): Shor on P_view gives S for every past payment. Here the stealth
   address also depends on an ML-KEM shared secret, so an attacker who starts from the public link and the chain data needs
   BOTH a discrete log and ML-KEM broken to link a payment (limits below).
   Limit (audit 1295 H-1): every key here, the ML-KEM one included, is derived from one deterministic wallet signature over a
   public request. An attacker who later breaks the receiving WALLET's own ECDSA key (its public key is exposed by any
   transaction) re-creates that signature and with it all keys: every payment and note of that wallet. No ML-KEM break needed.
   Link version st3 (end of this file, docs/pq-seed-v3.md) takes its ML-KEM key from a random secret backed up as a privacy phrase,
   so this limit does not apply to st3 payments while the phrase stays secret. Not quantum secure overall: funds stay under ECDSA.
   Limit (audit 1296 M-1): payments made before the tag change below carry tag = s_h[0]. Once such a one-time address has
   signed (every withdrawal does), a quantum attacker gets s_h = dlog(P_stealth) - dlog(P_spend) for each candidate link
   and so a 1-in-256 test per payment, without breaking ML-KEM. Payments built by this version use a separate tag (below) and do not leak this; the contract does not check the tag, so an outdated client can still write the old one.
   Funds stay ECDSA-controlled (EVM): this protects the payment <-> receiver link, not the money.

   Sender:   S = p_eph·P_view (33 bytes, compressed); (ct, ss) = ML-KEM-768.Encaps(kemPub);
             s_h = keccak256("loophole/pq/v1" || S || ss || keccak256(ct)); P_stealth = P_spend + s_h·G;
             view tag = keccak256("loophole/pq/v1/tag" || S || ss || keccak256(ct))[0]   (audit 1296 M-1; was s_h[0]).
   On chain: scheme PQ_SCHEME_ID (0x4C5051), ephemeralPubKey = P_eph(33) || ct(1088) || memoCt (0, or 64/128/256 + 16 bytes).
   Receiver: S = p_view·P_eph; ss = Decaps(ct); s_h; tag check (new tag OR the old s_h[0], so payments made before the change
             are still found; accepting both doubles the false tag passes to ~2/256 and reveals nothing); then P_spend + s_h·G
             must hash to the announced address.
   View tag: from (S, ss) under its own label, NOT from keccak(S) alone and NOT a byte of the scalar s_h: a tag from the ECDH
   secret alone would let a quantum attacker who recovered p_view test every announcement against every published meta-address
   (~1/256 false matches, enough to re-identify receivers among few users); a byte of s_h is learnable from the public keys
   once the one-time address signs (M-1 above). The contract does not check the tag. Cost: one ML-KEM decapsulation
   (~0.5 ms) per PQ announcement scanned.
   Memo: key = keccak256("loophole/memo/v1" || ss || S), nonce = keccak256(ct)[0:24], XChaCha20-Poly1305; plaintext is
   the UTF-8 note (<= 255 bytes) || 0x80 || zeros, padded to 64/128/256 bytes so the ciphertext length hides the note length.
   ML-KEM keys: keygen(d || z) with d = keccak256(r||s || "deepyield-stealth/mlkem-d/v1"), z = keccak256(r||s || ".../mlkem-z/v1")
   from the same key-request signature as the secp256k1 keys (no new wallet prompt). Cross-checked against kyber-py
   (independent FIPS 203 implementation) in server/pq_ref.py -> web/pq_vectors.json. */
import { secpUtils as secp, keccak, hex, unhex, addressOf, keysFromSignature, parseMeta as parseMetaV1 } from "./stealth-crypto.js";
import { ml_kem768, xchacha20poly1305 } from "./vendor/pq.js";
import { CHAINS } from "./chains.js";      // st3: a link is parsed only for a chain this client knows (docs/pq-seed-v3.md section 5 rule 2)   // vendored @noble/post-quantum 0.7.1 + @noble/ciphers 2.4.0, see vendor/SHA256SUMS

export const PQ_SCHEME_ID = 0x4C5051;               // ASCII "LPQ"; see src/StealthPay.sol
export const EPH_LEN = 33, CT_LEN = 1088, KEM_PUB_LEN = 1184, PQ_KEY_LEN = EPH_LEN + CT_LEN;
export const MEMO_MAX = 255, MEMO_BUCKETS = [64, 128, 256], MEMO_TAG = 16;
const N = secp.CURVE.n;
const utf8 = s => new TextEncoder().encode(s);
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const toBig = b => BigInt(hex(b));
const toBytes32 = n => unhex(n.toString(16).padStart(64, "0"));
const DOM_SH = utf8("loophole/pq/v1"), DOM_TAG = utf8("loophole/pq/v1/tag"), DOM_MEMO = utf8("loophole/memo/v1");

/** Valid lengths of a PQ ephemeralPubKey blob (same rule as StealthPay._fresh). */
export const isPqKeyLength = n => n === PQ_KEY_LEN || (n >= PQ_KEY_LEN + MEMO_TAG + 1 && n <= PQ_KEY_LEN + MEMO_BUCKETS[2] + MEMO_TAG);

// ---- keys
export function kemKeysFromRS(rs) {
  const seed = cat(keccak(cat(rs, utf8("deepyield-stealth/mlkem-d/v1"))), keccak(cat(rs, utf8("deepyield-stealth/mlkem-z/v1"))));
  const { publicKey, secretKey } = ml_kem768.keygen(seed);
  return { kemPub: publicKey, kemSecret: secretKey };
}
/** keysFromSignature (all its checks) + the ML-KEM-768 keypair from the same signature. The KEM seed is the CANONICAL (low-s) r||s,
 *  exactly what keysFromSignature derives the secp256k1 keys from, so a wallet that signs high-s gets the same v2 link as one that signs low-s.
 *  keys.legacy (raw high-s keys, scan/withdraw of old scheme-1 payments only) gets no KEM key: it is never put in a meta-address. */
export function pqKeysFromSignature(sigHex, account) {
  const k = keysFromSignature(sigHex, account);
  const s0 = secp.Signature.fromCompact(unhex(sigHex).slice(0, 64));
  return { ...k, ...kemKeysFromRS((s0.hasHighS() ? s0.normalizeS() : s0).toCompactRawBytes()) };
}

// ---- meta-address v2: st2:<chain>:<base64url(spendPub33 || viewPub33 || kemPub1184)>
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
export function b64url(b) {
  let s = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0), left = b.length - i;
    s += B64[n >> 18 & 63] + B64[n >> 12 & 63] + (left > 1 ? B64[n >> 6 & 63] : "") + (left > 2 ? B64[n & 63] : "");
  }
  return s;
}
export function unb64url(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("bad base64url");
  const out = []; let acc = 0, bits = 0;
  for (const c of s) { acc = (acc << 6) | B64.indexOf(c); bits += 6; if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 255); } }
  return Uint8Array.from(out);
}
export const metaAddressV2 = (keys, chain = "base") => "st2:" + chain + ":" + b64url(cat(keys.spendPub, keys.viewPub, keys.kemPub));
/** Parses v1 (st:<chain>:0x..., or bare 0x...) and v2 (st2:<chain>:<b64url>). Returns {version, spendPub, viewPub, kemPub?, chain?}. */
export function parseAnyMeta(s) {
  s = String(s).trim();
  if (/^st3:/.test(s)) return parseMetaV3(s);
  const m2 = s.match(/^st2:([a-z0-9]+):([A-Za-z0-9_-]+)$/);
  if (m2) {
    let b; try { b = unb64url(m2[2]); } catch { throw new Error("not a stealth meta-address"); }
    if (b.length !== 66 + KEM_PUB_LEN) throw new Error("not a stealth meta-address (bad v2 length)");
    const spendPub = b.slice(0, 33), viewPub = b.slice(33, 66), kemPub = b.slice(66);
    for (const p of [spendPub, viewPub]) secp.ProjectivePoint.fromHex(p);                // throws on a point not on the curve
    return { version: 2, chain: m2[1], spendPub, viewPub, kemPub };
  }
  const m1 = s.match(/^st:([a-z0-9]+):/);
  return { version: 1, chain: m1 ? m1[1] : null, ...parseMetaV1(s) };
}

// ---- shared secret
function shOf(S, ss, ct) { return keccak(cat(DOM_SH, S, ss, keccak(ct))); }
/** View tag (audit 1296 M-1): its own label over the same inputs, so it is not a byte of the scalar s_h. */
function tagOf(S, ss, ct) { return keccak(cat(DOM_TAG, S, ss, keccak(ct)))[0]; }
const tagHex = b => "0x" + b.toString(16).padStart(2, "0");
function memoKeyNonce(S, ss, ct) { return { key: keccak(cat(DOM_MEMO, ss, S)), nonce: keccak(ct).slice(0, 24) }; }
export function padMemo(text) {
  const b = utf8(text);
  if (b.length > MEMO_MAX) throw new Error("the note is longer than " + MEMO_MAX + " bytes");
  const size = MEMO_BUCKETS.find(x => x >= b.length + 1), out = new Uint8Array(size);
  out.set(b); out[b.length] = 0x80; return out;
}
export function unpadMemo(p) {
  let i = p.length - 1; while (i >= 0 && p[i] === 0) i--;
  if (i < 0 || p[i] !== 0x80) throw new Error("bad memo padding");
  return new TextDecoder("utf-8", { fatal: true }).decode(p.slice(0, i));
}

/** Sender: one-time address for a v2 meta-address. opts: {ephPriv, kemMsg (32 bytes, tests only), memo (string),
 *  legacyTag (tests only: build the pre-1296 tag s_h[0] to check that old payments are still found)}.
 *  Returns {stealth, eph (full blob hex: what goes on chain as ephemeralPubKey), ephPub (33-byte hex), viewTag, scheme}. */
export function deriveForPaymentPQ(metaOrParsed, opts = {}) {
  const m = typeof metaOrParsed === "string" ? parseAnyMeta(metaOrParsed) : metaOrParsed;
  if (!m.kemPub || m.kemPub.length !== KEM_PUB_LEN) throw new Error("this meta-address has no post-quantum key (v1 link)");
  const ephPriv = opts.ephPriv || secp.utils.randomPrivateKey();
  const S = secp.getSharedSecret(ephPriv, m.viewPub, true);
  const { cipherText: ct, sharedSecret: ss } = opts.kemMsg ? ml_kem768.encapsulate(m.kemPub, opts.kemMsg) : ml_kem768.encapsulate(m.kemPub);
  const sh = shOf(S, ss, ct);
  const P = secp.ProjectivePoint.fromHex(m.spendPub).add(secp.ProjectivePoint.fromPrivateKey(sh));
  const ephPub = secp.getPublicKey(ephPriv, true);
  let memoCt = new Uint8Array(0);
  if (opts.memo != null && opts.memo !== "") {
    const { key, nonce } = memoKeyNonce(S, ss, ct);
    memoCt = xchacha20poly1305(key, nonce).encrypt(padMemo(opts.memo));
  }
  return { stealth: addressOf(P.toRawBytes(true)), eph: hex(cat(ephPub, ct, memoCt)), ephPub: hex(ephPub), viewTag: tagHex(opts.legacyTag ? sh[0] : tagOf(S, ss, ct)), scheme: PQ_SCHEME_ID };
}

/** Receiver: does this PQ announcement pay me? keys need viewPriv, spendPub, spendPriv, kemSecret.
 *  Returns {stealth, stealthPriv, memo (string|null), memoError (bool)} or null. The tag check happens after decapsulation. */
export function checkAnnouncementPQ(keys, ephHex, viewTagHex) {
  if (!keys || !keys.kemSecret) return null;
  let b; try { b = unhex(ephHex); } catch { return null; }
  if (!isPqKeyLength(b.length) || (b[0] !== 2 && b[0] !== 3)) return null;
  const ephPub = b.slice(0, EPH_LEN), ct = b.slice(EPH_LEN, PQ_KEY_LEN), memoCt = b.slice(PQ_KEY_LEN);
  let S, ss;
  try { S = secp.getSharedSecret(keys.viewPriv, ephPub, true); ss = ml_kem768.decapsulate(ct, keys.kemSecret); } catch { return null; }
  const sh = shOf(S, ss, ct);
  // New tag (1296 M-1) or the old s_h[0] (payments made before the change). The address check below decides.
  let oldTag = false;
  if (viewTagHex) { const t = parseInt(viewTagHex, 16), nt = tagOf(S, ss, ct); if (t !== nt && t !== sh[0]) return null; oldTag = t !== nt; }      // audit 1298 L-16 / I-9: old-tag rows are labelled
  let P; try { P = secp.ProjectivePoint.fromHex(keys.spendPub).add(secp.ProjectivePoint.fromPrivateKey(sh)); } catch { return null; }
  const out = { stealth: addressOf(P.toRawBytes(true)), stealthPriv: hex(toBytes32((toBig(keys.spendPriv) + toBig(sh)) % N)), memo: null, memoError: false, oldTag };
  if (memoCt.length) {
    try { const { key, nonce } = memoKeyNonce(S, ss, ct); out.memo = unpadMemo(xchacha20poly1305(key, nonce).decrypt(memoCt)); }
    catch { out.memoError = true; }
  }
  return out;
}

/** Internal values for cross-checks against the Python reference (tests only). */
export function _pqDebug(metaParsed, ephPriv, kemMsg) {
  const S = secp.getSharedSecret(ephPriv, metaParsed.viewPub, true);
  const { cipherText: ct, sharedSecret: ss } = ml_kem768.encapsulate(metaParsed.kemPub, kemMsg);
  return { S: hex(S), ss: hex(ss), ct: hex(ct), sh: hex(shOf(S, ss, ct)), tag: tagHex(tagOf(S, ss, ct)), memoKey: hex(memoKeyNonce(S, ss, ct).key) };
}
export { ml_kem768 };

// ---- small helpers for the app (keep app.js changes few and local)
/** Any scheme: 33-byte key -> scheme 1 via `classic` (stealth-crypto checkAnnouncement), PQ blob -> checkAnnouncementPQ. */
export function checkAny(keys, ephHex, viewTagHex, classic) {
  const n = (String(ephHex || "").length - 2) / 2;
  if (n === EPH_LEN) return classic(keys, ephHex, viewTagHex);
  return isPqKeyLength(n) ? checkAnnouncementPQ(keys, ephHex, viewTagHex) : null;
}
/** ABI tail for a `bytes` argument: 32-byte length word + data right-padded to a multiple of 32 bytes (hex, no 0x). */
export function abiBytesTail(h) {
  const d = String(h).replace(/^0x/, ""), n = d.length / 2;
  return n.toString(16).padStart(64, "0") + d.padEnd(Math.ceil(n / 32) * 64, "0");
}

// ==== link version st3 (docs/pq-seed-v3.md): an ML-KEM key whose entropy does NOT come from the wallet signature (audit 1295 H-1), with a checksum (L-8).
// Implemented: mode 3a with the 24-word privacy phrase as the backup, no local copy (option 3 of section 3a: the phrase is asked each session).
// Not implemented in this round: the encrypted backup file and the passphrase / passkey local copy (they need Argon2id / WebAuthn PRF), and mode 3b.
const DOM3 = s => utf8("loophole/st3/" + s);
export const ST3_VERSION = 3, ST3_PAYLOAD_LEN = 1 + 33 + 33 + KEM_PUB_LEN, ST3_LEN = ST3_PAYLOAD_LEN + 4;
const modN1 = b => { const v = toBig(b) % N; return toBytes32(v === 0n ? 1n : v); };
const acct20 = a => { if (!/^0x[0-9a-fA-F]{40}$/.test(String(a))) throw new Error("bad account"); return unhex(a); };
/** Canonical (low-s) r||s of the key-request signature, the bytes pqKeysFromSignature uses (audit 1296 I-2). Call only after keysFromSignature accepted the signature. */
export function canonicalRS(sigHex) { const s0 = secp.Signature.fromCompact(unhex(sigHex).slice(0, 64)); return (s0.hasHighS() ? s0.normalizeS() : s0).toCompactRawBytes(); }
/** Section 3: m (32 random bytes) + rs + account -> the st3 key set. d, z bind the KEM key to the account (1298 I-9); spend3/view3 are separate from the st2 keys (1296 L-13). */
export function st3KeysFrom(m, rs, account) {
  if (!(m instanceof Uint8Array) || m.length !== 32) throw new Error("the st3 secret must be 32 bytes");
  if (!(rs instanceof Uint8Array) || rs.length !== 64) throw new Error("rs must be the 64-byte canonical r||s");
  const a = acct20(account), d = keccak(cat(DOM3("mlkem-d"), m, a)), z = keccak(cat(DOM3("mlkem-z"), m, a));
  const { publicKey: kemPub, secretKey: kemSecret } = ml_kem768.keygen(cat(d, z));
  const spendPriv = modN1(keccak(cat(DOM3("spend"), m, rs))), viewPriv = modN1(keccak(cat(DOM3("view"), m, rs)));
  const k = { spendPriv, viewPriv, spendPub: secp.getPublicKey(spendPriv, true), viewPub: secp.getPublicKey(viewPriv, true), kemPub, kemSecret };
  k.fp = st3Fingerprint(st3Payload(k)); return k;
}
const st3Payload = k => cat(Uint8Array.of(ST3_VERSION), k.spendPub, k.viewPub, k.kemPub);
const st3Checksum = (chain, payload) => { const c = utf8(chain); if (c.length > 255) throw new Error("bad chain"); return keccak(cat(DOM3("checksum"), Uint8Array.of(c.length), c, payload)).slice(0, 4); };
/** 80-bit fingerprint: 20 hex characters in groups of 4 (1298 L-19). */
export function st3Fingerprint(payload) { return hex(keccak(cat(DOM3("fp"), payload))).slice(2, 22).match(/..../g).join(" "); }
const knownChain = c => typeof c === "string" && Object.prototype.hasOwnProperty.call(CHAINS, c);
export function metaAddressV3(keys, chain) {
  if (!knownChain(chain)) throw new Error("unknown chain " + chain);
  const p = st3Payload(keys); return "st3:" + chain + ":" + b64url(cat(p, st3Checksum(chain, p)));
}
/** Strict base64url (section 5 rule 1): alphabet only, no padding, canonical (re-encoding gives the same text, so unused trailing bits are zero), exact length. */
export function unb64urlStrict(s, len) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length !== Math.ceil(len * 4 / 3)) throw new Error("bad base64url");
  const b = unb64url(s); if (b.length !== len || b64url(b) !== s) throw new Error("bad base64url (not canonical)");
  return b;
}
/** FIPS 203 (section 7.2) encapsulation-key check: every 12-bit coefficient of ek[0:1152] is < q = 3329, i.e. ByteEncode12(ByteDecode12(x)) == x. rho is not checked. */
export function kemPubModulusOk(ek) {
  if (!(ek instanceof Uint8Array) || ek.length !== KEM_PUB_LEN) return false;
  for (let i = 0; i < 1152; i += 3) { const a = ek[i] | ((ek[i + 1] & 15) << 8), b = (ek[i + 1] >> 4) | (ek[i + 2] << 4); if (a >= 3329 || b >= 3329) return false; }
  return true;
}
export class LinkError extends Error { constructor(msg, code) { super(msg); this.code = code; } }
/** st3 parser: every rule of section 5 (strict base64url, known chain, version and length, checksum, curve points, FIPS 203 ek check). */
export function parseMetaV3(s) {
  const m = String(s).trim().match(/^st3:([a-z0-9]+):([A-Za-z0-9_-]+)$/);
  if (!m) throw new LinkError("not a valid link", "format");
  if (!knownChain(m[1])) throw new LinkError("not a valid link: this page does not know the chain \"" + m[1] + "\"", "chain");
  let b; try { b = unb64urlStrict(m[2], ST3_LEN); } catch { throw new LinkError("This link is damaged or incomplete (wrong length or characters). Ask the receiver to send it again; nothing was paid.", "encoding"); }
  const payload = b.slice(0, ST3_PAYLOAD_LEN), sum = b.slice(ST3_PAYLOAD_LEN);
  if (payload[0] !== ST3_VERSION) throw new LinkError("not a valid link (version)", "version");
  if (hex(st3Checksum(m[1], payload)) !== hex(sum)) throw new LinkError("This link is damaged: its checksum does not match (a character was changed, lost or added). Ask the receiver to send it again; nothing was paid.", "checksum");
  const spendPub = payload.slice(1, 34), viewPub = payload.slice(34, 67), kemPub = payload.slice(67);
  try { for (const p of [spendPub, viewPub]) secp.ProjectivePoint.fromHex(p); } catch { throw new LinkError("not a valid link (key not on the curve)", "point"); }
  if (!kemPubModulusOk(kemPub)) throw new LinkError("not a valid link (its quantum-private key fails the FIPS 203 check)", "kem");
  return { version: 3, chain: m[1], spendPub, viewPub, kemPub, fp: st3Fingerprint(payload) };
}

// ---- the 24-word privacy phrase (section 3a): BIP-39 English words, its own checksum byte, so a wallet seed typed here fails it (1298 I-9)
export const PHRASE_WORDS = 24;
const phraseCheck = m => keccak(cat(DOM3("phrase"), m))[0];
const checkWords = w => { if (!Array.isArray(w) || w.length !== 2048) throw new Error("word list not loaded"); };
export function phraseFromSecret(m, words) {
  checkWords(words); if (!(m instanceof Uint8Array) || m.length !== 32) throw new Error("the st3 secret must be 32 bytes");
  let bits = ""; for (const x of [...m, phraseCheck(m)]) bits += x.toString(2).padStart(8, "0");
  return bits.match(/.{11}/g).map(b => words[parseInt(b, 2)]).join(" ");
}
/** NFKD, lower case, words split on any whitespace. */
export const normPhrase = s => String(s || "").normalize("NFKD").toLowerCase().trim().split(/\s+/).filter(Boolean);
export function secretFromPhrase(text, words) {
  checkWords(words); const w = normPhrase(text);
  if (w.length !== PHRASE_WORDS) throw new LinkError("A privacy phrase has exactly 24 words; this has " + w.length + ".", "count");
  const idx = w.map(x => words.indexOf(x)), badAt = idx.indexOf(-1);
  if (badAt >= 0) throw new LinkError("Word " + (badAt + 1) + " (\"" + w[badAt] + "\") is not on the word list.", "word");
  const bits = idx.map(i => i.toString(2).padStart(11, "0")).join(""), bytes = Uint8Array.from(bits.match(/.{8}/g), b => parseInt(b, 2));
  const m = bytes.slice(0, 32);
  if (bytes[32] !== phraseCheck(m)) throw new LinkError("This phrase does not check out (a word is wrong or out of order). It is not a Loophole privacy phrase, or it was copied with a mistake.", "checksum");
  return m;
}
export const newSt3Secret = () => { const m = new Uint8Array(32); globalThis.crypto.getRandomValues(m); return m; };
/** audit 1302 L-13: true when m's phrase would ALSO pass the BIP-39 checksum (SHA-256(m)[0] equals our check byte, 1 secret in 256). Such a phrase looks like a 24-word
 *  wallet seed, and a wallet seed typed into Restore would be taken as an st3 secret. The page draws a new secret at creation and refuses such a phrase at restore,
 *  so a real wallet seed is refused with certainty. Async (WebCrypto SHA-256). */
export async function st3SeedClash(m) {
  const h = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", m));
  return h[0] === phraseCheck(m);
}
/** A new st3 secret whose phrase can never pass as a BIP-39 wallet seed (audit 1302 L-13). */
export async function newSt3SecretSafe() { for (;;) { const m = newSt3Secret(); if (!(await st3SeedClash(m))) return m; } }
