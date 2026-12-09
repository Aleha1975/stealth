/* Node test for the quantum-private scheme (web/stealth-pq.js). No network. Run: node server/test_pq.mjs
   Checks: vectors from the independent Python reference (server/pq_ref.py: kyber-py + coincurve + pycryptodome), deterministic
   key derivation from the wallet signature, v1 and v2 round trips, wrong keys find nothing, view-tag filter, memo round trip and
   tamper rejection, length rule identical to StealthPay._fresh, vendored bundle hashes; st3 (docs/pq-seed-v3.md): python vectors, phrase, strict parser
   with checksum and FIPS 203 ek check, single-character changes (ST3_TRIALS, default 200000), scan of st2 + several st3 sets, wallet-key-only attacker. */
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
for (const [i, v] of V.filter(v => !v.kind).entries()) {      // st2 vectors; st3 ones ("kind": "st3") in section 9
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

// 9) link version st3 (docs/pq-seed-v3.md): independent ML-KEM seed, 24-word phrase, checksum, strict parser, FIPS 203 ek check, scan of st2 + st3
{ const S3 = await import("../web/stealth-pq.js"), CH = await import("../web/chains.js");
  const W = fs.readFileSync(path.join(WEB, "vendor/bip39-english.txt"), "utf8").trim().split("\n");
  const V3 = V.filter(v => v.kind === "st3");
  check("st3: python vectors present", V3.length >= 3, String(V3.length));
  for (const [i, v] of V3.entries()) {
    const k = S3.st3KeysFrom(unhex(v.m), unhex(v.rs), v.account);
    check(`st3 vec${i}: d/z -> kemPub/kemSecret == kyber-py KeyGen_internal(d, z)`, k256(k.kemPub) === v.kem_pub_keccak && k256(k.kemSecret) === v.kem_secret_keccak);
    check(`st3 vec${i}: spend3 / view3`, hex(k.spendPriv) === v.spend_priv && hex(k.viewPriv) === v.view_priv);
    check(`st3 vec${i}: link string (checksum over chain and payload) and fingerprint`, S3.metaAddressV3(k, v.chain) === v.link && k.fp === v.fingerprint);
    check(`st3 vec${i}: 24-word phrase <-> m`, S3.phraseFromSecret(unhex(v.m), W) === v.phrase && hex(S3.secretFromPhrase(v.phrase, W)) === v.m);
    const p = S3.parseAnyMeta(v.link);
    check(`st3 vec${i}: parses as version 3 with the same keys and fingerprint`, p.version === 3 && p.chain === v.chain && hex(p.kemPub) === hex(k.kemPub) && p.fp === v.fingerprint);
    const d = S3.deriveForPaymentPQ(v.link, { ephPriv: unhex(v.eph_priv), kemMsg: unhex(v.kem_m), memo: v.memo });
    check(`st3 vec${i}: payment blob, address and tag == python`, d.eph === v.eph && d.stealth.toLowerCase() === v.stealth && d.viewTag === v.view_tag);
    const r = S3.checkAnnouncementPQ(k, v.eph, v.view_tag);
    check(`st3 vec${i}: receiver finds it with the st3 set, same key and note, new tag`, !!r && r.stealthPriv === v.stealth_priv && (r.memo ?? "") === v.memo && r.oldTag === false);
    const rl = S3.checkAnnouncementPQ(k, v.eph, v.view_tag_legacy);
    check(`st3 vec${i}: an old-tag payment is still found and flagged oldTag (1298 L-16)`, !!rl && rl.stealth.toLowerCase() === v.stealth && (rl.oldTag === true || v.view_tag_legacy === v.view_tag));
    for (const [name, bad] of [["coefficient 3329 at the first position", v.link_bad_coef_first], ["coefficient 4095 at the last position", v.link_bad_coef_last]]) {
      let code = null; try { S3.parseAnyMeta(bad); } catch (e) { code = e.code; } check(`st3 vec${i}: FIPS 203 check refuses ${name} (valid checksum)`, code === "kem", String(code));
    }
    check(`st3 vec${i}: coefficient 3328 at the last position is accepted`, S3.parseAnyMeta(v.link_coef_3328_ok).version === 3);
  }
  // derivation rules
  const m = crypto.randomBytes(32), rs = crypto.randomBytes(64), acA = "0x" + "aa".repeat(20), acB = "0x" + "bb".repeat(20);
  const kA = S3.st3KeysFrom(m, rs, acA), kB = S3.st3KeysFrom(m, rs, acB), kR = S3.st3KeysFrom(m, crypto.randomBytes(64), acA);
  check("st3: one phrase under two accounts gives two ML-KEM keys (1298 I-9)", hex(kA.kemPub) !== hex(kB.kemPub));
  check("st3: the KEM key does not depend on the wallet signature; spend3/view3 do", hex(kA.kemPub) === hex(kR.kemPub) && hex(kA.spendPriv) !== hex(kR.spendPriv) && hex(kA.viewPriv) !== hex(kR.viewPriv));
  check("st3: spend3/view3 differ from the st2 keys of the same signature (1296 L-13)", hex(kA.spendPriv) !== hex(A.spendPriv) && hex(kA.viewPub) !== hex(A.viewPub));
  { const s3 = S3.canonicalRS(sig), s0 = secpUtils.Signature.fromCompact(unhex(sig).slice(0, 64)), hi = new secpUtils.Signature(s0.r, secpUtils.CURVE.n - s0.s).toCompactRawBytes();
    check("st3: rs is the canonical low-s r||s (a high-s copy gives the same st3 keys)", hex(S3.canonicalRS(hex(new Uint8Array([...hi, 27])))) === hex(s3) && !s0.hasHighS() === (hex(s3) === hex(unhex(sig).slice(0, 64)))); }
  // phrase
  let okRT = true; for (let i = 0; i < 200; i++) { const x = crypto.randomBytes(32); okRT = okRT && hex(S3.secretFromPhrase(S3.phraseFromSecret(x, W), W)) === hex(x); }
  check("st3 phrase: 200 random round trips", okRT);
  const ph = S3.phraseFromSecret(m, W), words = ph.split(" ");
  check("st3 phrase: case, NFKD and extra whitespace are normalised", hex(S3.secretFromPhrase("  " + words.map((w, i) => i % 2 ? w.toUpperCase() : w).join(" \n\t ") + " ", W)) === hex(m));
  const code = f => { try { f(); return null; } catch (e) { return e.code || e.message; } };
  check("st3 phrase: 23 or 25 words refused", code(() => S3.secretFromPhrase(words.slice(1).join(" "), W)) === "count" && code(() => S3.secretFromPhrase(ph + " abandon", W)) === "count");
  check("st3 phrase: a word not on the list refused", code(() => S3.secretFromPhrase(["notaword", ...words.slice(1)].join(" "), W)) === "word");
  { let refused = 0, n = 0; for (let i = 0; i < 24; i++) for (const alt of [W[(W.indexOf(words[i]) + 1) % 2048], W[(W.indexOf(words[i]) + 777) % 2048]]) { n++; const w2 = words.slice(); w2[i] = alt; if (code(() => S3.secretFromPhrase(w2.join(" "), W)) === "checksum") refused++; }
    check("st3 phrase: a changed word is refused by the checksum (8 bits: expect about 255/256)", refused >= n - 2, refused + "/" + n); }
  { const sw = words.slice(); [sw[3], sw[4]] = [sw[4], sw[3]]; check("st3 phrase: two swapped words refused (or, 1/256, same words)", sw[3] === sw[4] || code(() => S3.secretFromPhrase(sw.join(" "), W)) === "checksum"); }
  { // a real BIP-39 wallet seed (SHA-256 checksum) typed into the restore field: our checksum byte is different (1298 I-9)
    let refused = 0; for (let i = 0; i < 50; i++) { const ent = crypto.randomBytes(32), cs = crypto.createHash("sha256").update(ent).digest()[0];
      const bits = [...ent, cs].map(x => x.toString(2).padStart(8, "0")).join(""), mn = bits.match(/.{11}/g).map(b => W[parseInt(b, 2)]).join(" ");
      if (code(() => S3.secretFromPhrase(mn, W)) === "checksum") refused++; }
    check("st3 phrase: BIP-39 wallet seeds are refused (expect ~50/50)", refused >= 48, refused + "/50"); }
  // parser rules (section 5)
  const L = S3.metaAddressV3(kA, "base"), body = L.split(":")[2];
  check("st3 link: 1674 base64url characters, st3:<chain>: prefix", body.length === 1674 && L.startsWith("st3:base:"));
  check("st3 link: chainOfMeta / unknownChainOfMeta / pickChain know st3", CH.chainOfMeta(L)?.key === "base" && CH.unknownChainOfMeta("st3:zz:AAAA") === "zz" && CH.pickChain("?to=" + L).key === "base");
  check("st3 link: unknown chain refused", code(() => S3.parseAnyMeta("st3:zz:" + body)) === "chain" && code(() => S3.parseAnyMeta("st3:constructor:" + body)) === "chain");
  check("st3 link: the same payload under another known chain fails the checksum", code(() => S3.parseAnyMeta("st3:rh:" + body)) === "checksum");
  { const last = body.slice(-1), i = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".indexOf(last), nonCanon = body.slice(0, -1) + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[i | 1];
    check("st3 link: non-canonical base64url (unused trailing bits set) refused", (i & 15) !== 0 || code(() => S3.parseAnyMeta("st3:base:" + nonCanon)) === "encoding"); }
  check("st3 link: padding, '+' or '/', truncation, extra characters refused", ["==", "A"].every(x => code(() => S3.parseAnyMeta(L + x)) !== null) && code(() => S3.parseAnyMeta("st3:base:" + body.slice(0, -1))) === "encoding" && code(() => S3.parseAnyMeta("st3:base:+" + body.slice(1))) === "format" && code(() => S3.parseAnyMeta("st3:base:/" + body.slice(1))) === "format");
  { // any rho is accepted (the last 32 bytes of ek are not checked)
    const p = S3.unb64urlStrict(body, S3.ST3_LEN).slice(0, S3.ST3_PAYLOAD_LEN); p.set(crypto.randomBytes(32), S3.ST3_PAYLOAD_LEN - 32);
    const te = new TextEncoder(), c = te.encode("base"), cs = keccak_256(new Uint8Array([...te.encode("loophole/st3/checksum"), c.length, ...c, ...p])).slice(0, 4);
    check("st3 link: any rho accepted", S3.parseAnyMeta("st3:base:" + b64url(new Uint8Array([...p, ...cs]))).version === 3);
    const pv = p.slice(); pv[0] = 2; const csv = keccak_256(new Uint8Array([...te.encode("loophole/st3/checksum"), c.length, ...c, ...pv])).slice(0, 4);
    check("st3 link: version byte other than 0x03 refused", code(() => S3.parseAnyMeta("st3:base:" + b64url(new Uint8Array([...pv, ...csv])))) === "version");
    const pp = p.slice(); pp[1] = 5; const csp = keccak_256(new Uint8Array([...te.encode("loophole/st3/checksum"), c.length, ...c, ...pp])).slice(0, 4);
    check("st3 link: spend key not on the curve refused (valid checksum)", code(() => S3.parseAnyMeta("st3:base:" + b64url(new Uint8Array([...pp, ...csp])))) === "point"); }
  { // single-character changes of many random valid links (section 8 asks 10^6; ST3_TRIALS sets it, default 200000)
    const TR = Number(process.env.ST3_TRIALS || 200000), AL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", links = Array.from({ length: 20 }, () => S3.metaAddressV3(S3.st3KeysFrom(crypto.randomBytes(32), crypto.randomBytes(64), acA), "base").split(":")[2]);
    let passed = 0; const t0 = performance.now();
    for (let i = 0; i < TR; i++) { const b = links[i % links.length], pos = (i * 7919) % b.length; let ch = AL[(AL.indexOf(b[pos]) + 1 + (i % 63)) % 64]; const nb = b.slice(0, pos) + ch + b.slice(pos + 1); try { S3.parseMetaV3("st3:base:" + nb); passed++; } catch {} }
    check("st3 link: " + TR + " single-character changes all refused (" + ((performance.now() - t0) / 1000).toFixed(1) + " s)", passed === 0, "passed " + passed); }
  { const m2b = S3.parseAnyMeta(metaAddressV2(A, "rh")); check("st2 links still parse as version 2 (old links keep working for payers)", m2b.version === 2 && !m2b.fp); }
  // scan: a key set with st2 and two st3 secrets finds payments to all three links; a wallet-key-only attacker (signature known, m unknown) finds st2 only
  const m2nd = crypto.randomBytes(32), rsA = S3.canonicalRS(sig), set1 = S3.st3KeysFrom(m, rsA, acct), set2 = S3.st3KeysFrom(m2nd, rsA, acct);
  const pay2 = deriveForPaymentPQ(metaAddressV2(A, "rh")), pay31 = deriveForPaymentPQ(S3.metaAddressV3(set1, "rh")), pay32 = deriveForPaymentPQ(S3.metaAddressV3(set2, "rh"));
  const sets = [["st2", A], ["st3:0", set1], ["st3:1", set2]], whoFinds = d => sets.filter(([, k]) => checkAnnouncementPQ(k, d.eph, d.viewTag)?.stealth === d.stealth).map(([n]) => n).join();
  check("st3 scan: every payment is found by exactly the set it was made for (several st3 secrets per account)", whoFinds(pay2) === "st2" && whoFinds(pay31) === "st3:0" && whoFinds(pay32) === "st3:1");
  const attacker = pqKeysFromSignature(sig, acct);      // H-1 attacker model: re-created the signature from the wallet key, has no phrase
  check("st3 scan: the wallet-key-only attacker finds the st2 payment and none of the st3 payments", checkAnnouncementPQ(attacker, pay2.eph, pay2.viewTag)?.stealth === pay2.stealth && [pay31, pay32].every(d => (checkAnnouncementPQ(attacker, d.eph, null)?.stealth ?? null) !== d.stealth));
  { const t3 = S3.st3KeysFrom(crypto.randomBytes(32), rsA, acct), byHand = deriveForPayment({ spendPub: t3.spendPub, viewPub: t3.viewPub });      // a classic link built by hand from an st3 link's two keys
    check("st3 scan: a scheme-1 payment to the st3 keys is found by the st3 set (labelled classic)", checkAnnouncement(t3, byHand.ephPub, byHand.viewTag)?.stealth === byHand.stealth && CH.pqRowLabel("st3", false, false) === "classic"); }
  check("st3 row labels: st3 / st2 / old tag / classic", CH.pqRowLabel("st3", true, false) === "quantum-private" && /older link: limited protection/.test(CH.pqRowLabel("st2", true, false)) && /old view tag: limited/.test(CH.pqRowLabel("st3", true, true)) && CH.pqRowLabel("st2", false, false) === "");
  // pay side
  check("st3 pay: refused before any signature on a pq: false chain, payable on a pq: true chain", /not enabled on Robinhood Chain/.test(CH.st3Refusal(3, CH.CHAINS.rh)) && CH.st3Refusal(3, CH.CHAINS.base) === "" && CH.st3Refusal(2, CH.CHAINS.rh) === "");
  check("st3 pay: scheme notes (st3 quantum-private on pq chains, st2 = older link: limited protection)", /st3 link/.test(CH.pqSchemeNote(3, CH.CHAINS.base)) && /privacy phrase/.test(CH.pqSchemeNote(3, CH.CHAINS.base)) && /older st2 link: limited protection/.test(CH.pqSchemeNote(2, CH.CHAINS.base)) && /not enabled on Robinhood Chain/.test(CH.pqSchemeNote(3, CH.CHAINS.rh)));
  { const L2 = S3.metaAddressV3(kA, "base"), pos = 900, bad = L2.slice(0, pos) + (L2[pos] === "A" ? "B" : "A") + L2.slice(pos + 1); let msg = ""; try { S3.parseAnyMeta(bad); } catch (e) { msg = e.message; }
    check("st3 pay: a damaged link gets the clear checksum message", /damaged: its checksum does not match/.test(msg) && /nothing was paid/.test(msg), msg); }
  { const t = CH.st3ReceiveText(CH.CHAINS.base);
    check("st3 wording: section 7 text on pq chains only; never 'fully quantum secure'; funds under ECDSA; loss sentence", !!t && CH.st3ReceiveText(CH.CHAINS.rh) === null && /ECDSA/.test(t.note) && /privacy phrase stays secret/.test(t.note) && /older links are not covered/.test(t.note) && /cannot be found or spent/.test(t.lose) && ![t.note, t.lose, t.older, CH.pqSchemeNote(3, CH.CHAINS.base)].some(x => /fully quantum|quantum[- ]secure|quantum[- ]proof/i.test(x))); }
  { const appSrc = fs.readFileSync(path.join(WEB, "app.js"), "utf8"), html = fs.readFileSync(path.join(WEB, "app.html"), "utf8");
    { const blk = appSrc.slice(appSrc.indexOf("// ---- st3 (docs/pq-seed-v3.md"), appSrc.indexOf("// ---- history page cache")), sets = blk.match(/(localStorage|sessionStorage|indexedDB)[^;]*/g) || [];
      check("st3 app: no m / phrase ever written to storage (the st3 block writes only the public fingerprint list)", blk.length > 1000 && sets.filter(x => /setItem|put\(|indexedDB/.test(x)).length === 1 && /localStorage\.setItem\(st3FpKey\(\), JSON\.stringify\(\[\.\.\.a, fp\]/.test(blk) && !/st3-phrase-in"\)\.value\s*\)?;?\s*localStorage/.test(blk)); }
    check("st3 app: the link appears only after the full phrase is typed back (create) and restore can compare a link or fingerprint", /if \(!st3Same\(\[\.\.\.got\], \[\.\.\.st3Pending\]\)\) \{ \$\("st3-phrase"\)\.hidden = false; throw/.test(appSrc) && appSrc.indexOf("st3Add(st3Pending, \"create\")") > appSrc.indexOf("if (!st3Same(") && /This phrase gives a different link/.test(appSrc));
    check("st3 app: Restore / Create both offered, the older links box holds st2 and v1 with the older-link line", /id="st3-restore"/.test(html) && /id="st3-new"/.test(html) && /id="meta-v2"/.test(html) && /id="meta-older-note"/.test(html) && /Loophole privacy phrase \(not a wallet seed\)/.test(html));
    check("st3 app: the payer refuses st3 on pq: false before ensureChain / signature, pays st3 with the PQ scheme", appSrc.indexOf("const r3 = st3Refusal(m.version, C); if (r3) throw") > 0 && appSrc.indexOf("const r3 = st3Refusal(m.version, C)") < appSrc.indexOf("await ensureChain();\n    if (pq) await requirePqContract();") && /const pq = \(m\.version === 2 \|\| m\.version === 3\) && !!C\.pq;/.test(appSrc)); }
}

console.log((bad ? "RESULT FAIL " : "RESULT PASS ") + ok + " checks ok, " + bad + " failed, python vectors " + V.length);
process.exit(bad ? 1 : 0);
