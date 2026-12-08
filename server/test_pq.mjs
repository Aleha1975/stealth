/* Node test for the quantum-private scheme (web/stealth-pq.js). No network. Run: node server/test_pq.mjs
   Checks: vectors from the independent Python reference (server/pq_ref.py: kyber-py + coincurve + pycryptodome), deterministic
   key derivation from the wallet signature, v1 and v2 round trips, wrong keys find nothing, view-tag filter, memo round trip and
   tamper rejection, length rule identical to StealthPay._fresh, vendored bundle hashes. */
import fs from "fs"; import path from "path"; import crypto from "crypto"; import { fileURLToPath } from "url";
import { deriveForPayment, checkAnnouncement, metaAddress, parseMeta, signKeyRequestWith, addressFromPriv, keysFromSignature, secpUtils, hex, unhex } from "../web/stealth-crypto.js";
import { PQ_SCHEME_ID, kemKeysFromRS, pqKeysFromSignature, metaAddressV2, parseAnyMeta, deriveForPaymentPQ, checkAnnouncementPQ, isPqKeyLength, b64url, unb64url, padMemo, unpadMemo, _pqDebug, ml_kem768 } from "../web/stealth-pq.js";
import { paymentNonce } from "../web/pay-auth.js";
import { chainOfMeta, pickChain } from "../web/chains.js";
import { keccak_256 } from "../web/vendor/noble.js";
const HERE = path.dirname(fileURLToPath(import.meta.url)), WEB = path.join(HERE, "../web");
let ok = 0, bad = 0;
const check = (name, pass, extra = "") => { if (pass) ok++; else { bad++; console.log("FAIL " + name + (extra ? "  " + extra : "")); } };
const k256 = b => hex(keccak_256(b));
const randKeys = () => { const sk = secpUtils.utils.randomPrivateKey(), vk = secpUtils.utils.randomPrivateKey();
  return { spendPriv: sk, viewPriv: vk, spendPub: secpUtils.getPublicKey(sk, true), viewPub: secpUtils.getPublicKey(vk, true), ...kemKeysFromRS(crypto.randomBytes(64)) }; };
const flip = (h, byteIdx) => { const b = unhex(h); b[byteIdx] ^= 1; return hex(b); };

// 1) independent reference vectors
const V = JSON.parse(fs.readFileSync(path.join(WEB, "pq_vectors.json"), "utf8"));
for (const [i, v] of V.entries()) {
  const kk = kemKeysFromRS(unhex(v.rs));
  check(`vec${i}: ML-KEM keygen(d||z) == kyber-py KeyGen_internal(d,z) (ek)`, k256(kk.kemPub) === v.kem_pub_keccak);
  check(`vec${i}: ML-KEM decapsulation key`, k256(kk.kemSecret) === v.kem_secret_keccak);
  const keys = { spendPriv: unhex(v.spend_priv), viewPriv: unhex(v.view_priv), spendPub: secpUtils.getPublicKey(unhex(v.spend_priv), true), viewPub: secpUtils.getPublicKey(unhex(v.view_priv), true), ...kk };
  check(`vec${i}: meta v2 string`, metaAddressV2(keys, "rh") === v.meta_v2);
  const pm = parseAnyMeta(v.meta_v2);
  const dbg = _pqDebug(pm, unhex(v.eph_priv), unhex(v.kem_m));
  check(`vec${i}: S, ss, s_h`, dbg.S === v.S && dbg.ss === v.ss && dbg.sh === v.sh);
  check(`vec${i}: 1296 M-1 view tag = keccak("loophole/pq/v1/tag"||S||ss||keccak(ct))[0] (Python), legacy = s_h[0]`, dbg.tag === v.view_tag && v.view_tag_legacy === "0x" + v.sh.slice(2, 4));
  const d = deriveForPaymentPQ(v.meta_v2, { ephPriv: unhex(v.eph_priv), kemMsg: unhex(v.kem_m), memo: v.memo });
  check(`vec${i}: sender blob (eph || ct || memo) byte-identical`, d.eph === v.eph, d.eph.length + " vs " + v.eph.length);
  check(`vec${i}: sender stealth address + view tag`, d.stealth.toLowerCase() === v.stealth && d.viewTag === v.view_tag);
  const r = checkAnnouncementPQ(keys, v.eph, v.view_tag);
  check(`vec${i}: receiver finds it, same private key and memo`, !!r && r.stealth.toLowerCase() === v.stealth && r.stealthPriv === v.stealth_priv && (r.memo ?? "") === v.memo && !r.memoError);
  check(`vec${i}: stealth private key controls the stealth address`, !!r && addressFromPriv(unhex(r.stealthPriv)).toLowerCase() === v.stealth);
  const rl = checkAnnouncementPQ(keys, v.eph, v.view_tag_legacy);
  check(`vec${i}: 1296 M-1 backward compat: a payment with the OLD tag s_h[0] is still found`, !!rl && rl.stealth.toLowerCase() === v.stealth && rl.stealthPriv === v.stealth_priv);
  const dl = deriveForPaymentPQ(v.meta_v2, { ephPriv: unhex(v.eph_priv), kemMsg: unhex(v.kem_m), memo: v.memo, legacyTag: true });
  check(`vec${i}: legacy sender option reproduces the old tag, same address and blob`, dl.viewTag === v.view_tag_legacy && dl.stealth === d.stealth && dl.eph === d.eph);
}

// 2) deterministic keys from the ONE wallet signature (no new prompt)
const wpriv = unhex("0x" + "45".repeat(32)), acct = addressFromPriv(wpriv);
const sig = signKeyRequestWith(wpriv, acct);
const A = pqKeysFromSignature(sig, acct), B = pqKeysFromSignature(sig, acct);
check("pq keys deterministic", hex(A.kemPub) === hex(B.kemPub) && hex(A.kemSecret) === hex(B.kemSecret) && A.kemPub.length === 1184 && A.kemSecret.length === 2400);
const v27 = parseInt(sig.slice(-2), 16), sig0 = sig.slice(0, -2) + (v27 - 27).toString(16).padStart(2, "0");
check("v=0/1 vs 27/28 gives the same ML-KEM key", hex(pqKeysFromSignature(sig0, acct).kemPub) === hex(A.kemPub));
check("secp256k1 keys unchanged by v2 (v1 links keep working)", hex(A.spendPriv) === hex(keysFromSignature(sig, acct).spendPriv) && hex(A.viewPub) === hex(keysFromSignature(sig, acct).viewPub));
const wpriv2 = unhex("0x" + "46".repeat(32)), acct2 = addressFromPriv(wpriv2);
check("another wallet -> another ML-KEM key", hex(pqKeysFromSignature(signKeyRequestWith(wpriv2, acct2), acct2).kemPub) !== hex(A.kemPub));
let threw = false; try { pqKeysFromSignature(sig, acct2); } catch { threw = true; } check("pq keys: wrong account refused (same checks as v1)", threw);
// the d/z labels are what the doc says
{ const rs = unhex(sig).slice(0, 64), te = new TextEncoder();
  const seed = new Uint8Array([...keccak_256(new Uint8Array([...rs, ...te.encode("deepyield-stealth/mlkem-d/v1")])), ...keccak_256(new Uint8Array([...rs, ...te.encode("deepyield-stealth/mlkem-z/v1")]))]);
  check("seed = keccak(rs||mlkem-d) || keccak(rs||mlkem-z)", hex(ml_kem768.keygen(seed).publicKey) === hex(A.kemPub)); }

// 3) meta-addresses: v1 and v2 both parse; chain detection; base64url
const m1 = metaAddress(A, "rh"), m2 = metaAddressV2(A, "rh");
const p1 = parseAnyMeta(m1), p2 = parseAnyMeta(m2);
check("parse v1", p1.version === 1 && p1.chain === "rh" && hex(p1.spendPub) === hex(A.spendPub) && !p1.kemPub);
check("parse v1 bare 0x", parseAnyMeta(m1.split(":")[2]).version === 1);
check("parse v2", p2.version === 2 && p2.chain === "rh" && hex(p2.viewPub) === hex(A.viewPub) && hex(p2.kemPub) === hex(A.kemPub));
check("v2 meta length (chars)", m2.length === "st2:rh:".length + 1667, String(m2.length));
check("chainOfMeta/pickChain read st2:", chainOfMeta(m2)?.key === "rh" && chainOfMeta("st2:base:AAAA")?.key === "base" && pickChain("?to=" + m2).key === "rh" && chainOfMeta("st2:xx:AA") === null);
check("v1 parseMeta refuses v2 (old pages cannot misread it)", (() => { try { parseMeta(m2); return false; } catch { return true; } })());
for (const badMeta of ["st2:rh:" + m2.split(":")[2].slice(0, -4), "st2:rh:" + m2.split(":")[2] + "AAAA", "st2:rh:+/==", "st2:rh:" + b64url(new Uint8Array(1250))]) {
  threw = false; try { parseAnyMeta(badMeta); } catch { threw = true; } check("bad v2 meta refused: " + badMeta.slice(0, 20) + "…(" + badMeta.length + ")", threw);
}
{ let okb = true; for (let n = 0; n < 70; n++) { const b = crypto.randomBytes(n); okb = okb && b64url(b) === Buffer.from(b).toString("base64url") && hex(unb64url(b64url(b))) === hex(b); } check("base64url == Node's base64url, round trip", okb); }

// 4) round trips v1 and v2, wrong key, view tag
const dv1 = deriveForPayment(p2);   // a v2 meta can still receive a classic payment (same spend/view keys)
check("v1 round trip (from v2 meta's classic part)", checkAnnouncement(A, dv1.ephPub, dv1.viewTag)?.stealth === dv1.stealth);
const dv2 = deriveForPaymentPQ(m2);
check("v2 blob: 1121 bytes without memo, scheme id", unhex(dv2.eph).length === 1121 && dv2.scheme === PQ_SCHEME_ID && PQ_SCHEME_ID === 5001297 && dv2.ephPub === dv2.eph.slice(0, 68));
const rv2 = checkAnnouncementPQ(A, dv2.eph, dv2.viewTag);
check("v2 round trip", !!rv2 && rv2.stealth === dv2.stealth && addressFromPriv(unhex(rv2.stealthPriv)) === dv2.stealth && rv2.memo === null);
check("v2 without tag (withdraw path re-derives)", checkAnnouncementPQ(A, dv2.eph, null)?.stealth === dv2.stealth);
check("v2 two payments -> two addresses", deriveForPaymentPQ(m2).stealth !== dv2.stealth);
const O = randKeys();
check("wrong receiver: v2 not found (with tag / without tag)", checkAnnouncementPQ(O, dv2.eph, dv2.viewTag) === null && (checkAnnouncementPQ(O, dv2.eph, null)?.stealth ?? null) !== dv2.stealth);
check("same ECDH keys but another ML-KEM key cannot find it", (checkAnnouncementPQ({ ...A, kemSecret: O.kemSecret }, dv2.eph, null)?.stealth ?? null) !== dv2.stealth);
check("ECDH part alone (classic scheme on the blob) finds nothing", checkAnnouncement(A, dv2.eph, dv2.viewTag) === null && checkAnnouncement(A, dv2.ephPub, dv2.viewTag)?.stealth !== dv2.stealth);
// 1296 M-1: the tag is no longer a byte of s_h, and both tags are accepted
{ const dbg = _pqDebug(p2, unhex("0x" + "07".repeat(32)), unhex("0x" + "09".repeat(32)));
  const d = deriveForPaymentPQ(m2, { ephPriv: unhex("0x" + "07".repeat(32)), kemMsg: unhex("0x" + "09".repeat(32)) });
  check("1296 M-1: new payments use the separate tag, not s_h[0]", d.viewTag === dbg.tag);
  let differ = 0, foundOld = 0, foundNew = 0; const n = 64;
  for (let i = 0; i < n; i++) { const e = crypto.randomBytes(32), km = crypto.randomBytes(32);
    const dn = deriveForPaymentPQ(m2, { ephPriv: e, kemMsg: km }), dold = deriveForPaymentPQ(m2, { ephPriv: e, kemMsg: km, legacyTag: true });
    if (dn.viewTag !== dold.viewTag) differ++;
    if (checkAnnouncementPQ(A, dn.eph, dn.viewTag)?.stealth === dn.stealth) foundNew++;
    if (checkAnnouncementPQ(A, dold.eph, dold.viewTag)?.stealth === dold.stealth) foundOld++; }
  check("1296 M-1: new tag differs from s_h[0] in most payments", differ >= n - 4, differ + "/" + n);
  check("1296 M-1: scanner finds new-tag and old-tag payments", foundNew === n && foundOld === n, foundNew + "/" + foundOld);
  // a tag that is neither is refused
  const bad = [...Array(256).keys()].find(t => t !== parseInt(d.viewTag, 16) && t !== parseInt(dbg.sh.slice(2, 4), 16));
  check("1296 M-1: a tag matching neither form is refused", checkAnnouncementPQ(A, d.eph, "0x" + bad.toString(16).padStart(2, "0")) === null); }
{ // of the 256 possible tags exactly the new one and the legacy s_h[0] pass (one value if they happen to be equal)
  let pass = 0; for (let t = 0; t < 256; t++) if (checkAnnouncementPQ(A, dv2.eph, "0x" + t.toString(16).padStart(2, "0"))) pass++;
  check("wrong view tag rejected (only the new and the legacy tag pass)", pass >= 1 && pass <= 2 && !!checkAnnouncementPQ(A, dv2.eph, dv2.viewTag), "pass " + pass); }
check("v1 key given to the PQ checker -> null", checkAnnouncementPQ(A, dv1.ephPub, dv1.viewTag) === null && checkAnnouncementPQ(A, "0x", null) === null && checkAnnouncementPQ(A, "0xzz", null) === null);
check("tampered ciphertext -> not found", checkAnnouncementPQ(A, flip(dv2.eph, 600), null)?.stealth !== dv2.stealth);
check("tampered ephemeral key -> not found", (checkAnnouncementPQ(A, flip(dv2.eph, 5), null)?.stealth ?? null) !== dv2.stealth);
check("off-curve ephemeral key tolerated", checkAnnouncementPQ(A, "0x02" + "ff".repeat(32) + dv2.eph.slice(68), null) === null);
// tag filter on many foreign announcements: about 1/256 pass the tag, none is accepted as ours
{ let tagPass = 0, hits = 0; const n = 600;
  for (let i = 0; i < n; i++) { const d = deriveForPaymentPQ(parseAnyMeta(metaAddressV2(O, "rh")));
    const S0 = checkAnnouncementPQ(A, d.eph, null); if (S0 && S0.stealth === d.stealth) hits++;
    if (checkAnnouncementPQ(A, d.eph, d.viewTag)) tagPass++; }
  check("600 foreign PQ announcements: none is ours, tag passes rarely (~2/256 with both tags)", hits === 0 && tagPass <= 20, "tag passes " + tagPass); }

// 5) memo
for (const note of ["hi", "invoice #42 – thanks 🙏", "x".repeat(63), "y".repeat(64), "z".repeat(127), "w".repeat(255)]) {
  const d = deriveForPaymentPQ(m2, { memo: note }), r = checkAnnouncementPQ(A, d.eph, d.viewTag);
  const ml = unhex(d.eph).length - 1121, plen = new TextEncoder().encode(note).length;
  check(`memo round trip (${plen} bytes -> ct ${ml})`, !!r && r.memo === note && !r.memoError && [80, 144, 272].includes(ml) && isPqKeyLength(1121 + ml));
}
threw = false; try { deriveForPaymentPQ(m2, { memo: "v".repeat(256) }); } catch { threw = true; } check("memo > 255 bytes refused", threw);
check("empty memo = no memo bytes", unhex(deriveForPaymentPQ(m2, { memo: "" }).eph).length === 1121);
{ const d = deriveForPaymentPQ(m2, { memo: "secret note" });
  const t1 = checkAnnouncementPQ(A, flip(d.eph, 1121 + 3), d.viewTag), t2 = checkAnnouncementPQ(A, flip(d.eph, unhex(d.eph).length - 1), d.viewTag);
  check("tampered memo body: payment still found, memo rejected", !!t1 && t1.stealth === d.stealth && t1.memo === null && t1.memoError === true);
  check("tampered memo tag: memo rejected", !!t2 && t2.memo === null && t2.memoError === true);
  const cut = d.eph.slice(0, d.eph.length - 2 * 16);  // memo truncated
  check("truncated memo: memo rejected or blob invalid", (checkAnnouncementPQ(A, cut, d.viewTag)?.memo ?? null) === null);
  check("other receiver cannot read the memo", (checkAnnouncementPQ(O, d.eph, null)?.memo ?? null) === null);
  const d2 = deriveForPaymentPQ(m2, { memo: "secret note" });
  check("same note twice -> different ciphertexts", d.eph.slice(-288) !== d2.eph.slice(-288)); }
check("pad/unpad", unpadMemo(padMemo("abc")) === "abc" && padMemo("").length === 64 && padMemo("a".repeat(64)).length === 128 && padMemo("a".repeat(255)).length === 256);

// 6) length rule == StealthPay._fresh (PQ part) and paymentNonce over the full blob
{ let same = true; for (let n = 0; n < 1500; n++) { const sol = n === 33 || !(n < 1121 || n > 1121 + 272 || (n !== 1121 && n < 1121 + 17)); same = same && (sol === (n === 33 || isPqKeyLength(n))); } check("isPqKeyLength matches the contract rule for 0..1499", same); }
{ const a = { chainId: 4663, stealthPay: "0x" + "11".repeat(20), token: "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168", stealth: dv2.stealth, eph: dv2.eph, viewTag: dv2.viewTag, fee: 50000n, feeRecipient: "0x" + "44".repeat(20) };
  const dm = deriveForPaymentPQ(m2, { memo: "m" });
  check("paymentNonce commits to the whole PQ blob (memo cannot be stripped)", paymentNonce(a) !== paymentNonce({ ...a, eph: dv2.eph + "00".repeat(80) }) && paymentNonce({ ...a, eph: dm.eph }) !== paymentNonce({ ...a, eph: dm.eph.slice(0, 2 + 2 * 1121) })); }

// 7) vendored bundle integrity
{ const sums = fs.readFileSync(path.join(WEB, "vendor/SHA256SUMS"), "utf8").trim().split("\n").map(l => l.split(/\s+/));
  check("vendor/SHA256SUMS lists pq.js and both new licenses", ["pq.js", "LICENSE-noble-post-quantum", "LICENSE-noble-ciphers"].every(f => sums.some(s => s[1] === f)));
  check("vendor files match SHA256SUMS", sums.every(([h, f]) => crypto.createHash("sha256").update(fs.readFileSync(path.join(WEB, "vendor", f))).digest("hex") === h)); }

// 8) cost of scanning
{ const ds = Array.from({ length: 200 }, () => deriveForPaymentPQ(parseAnyMeta(metaAddressV2(O, "rh"))));
  const t = performance.now(); for (const d of ds) checkAnnouncementPQ(A, d.eph, d.viewTag);
  console.log("scan cost: " + ((performance.now() - t) / ds.length).toFixed(2) + " ms per PQ announcement (decapsulation + ECDH + hash)"); }

console.log((bad ? "RESULT FAIL " : "RESULT PASS ") + ok + " checks ok, " + bad + " failed, python vectors " + V.length);
process.exit(bad ? 1 : 0);
