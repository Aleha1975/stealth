#!/usr/bin/env python3
"""Independent reference for Loophole "pq/v1" (hybrid secp256k1 ECDH + ML-KEM-768), used to cross-check web/stealth-pq.js.
Different code base on every layer: kyber-py (pure-Python FIPS 203), coincurve (libsecp256k1), eth-hash keccak,
pycryptodome XChaCha20-Poly1305. Prints JSON test vectors (web/pq_vectors.json) and checks the round trip itself.

  pip install kyber-py coincurve "eth-hash[pycryptodome]" pycryptodome
  python3 server/pq_ref.py > web/pq_vectors.json

Scheme (see web/stealth-pq.js header):
  keys:     rs = r||s of the key-request signature; spend/view as v1: keccak256(rs || label) mod n
            ML-KEM-768 KeyGen_internal(d, z), d = keccak256(rs || "deepyield-stealth/mlkem-d/v1"), z = keccak256(rs || ".../mlkem-z/v1")
  meta v2:  "st2:<chain>:" + base64url_nopad(P_spend || P_view || ek)
  sender:   S = p_eph * P_view (compressed 33); (K, c) = Encaps_internal(ek, m); s_h = keccak256("loophole/pq/v1" || S || K || keccak256(c))
            P_stealth = P_spend + s_h*G; blob = P_eph || c || memoCt
            view tag = keccak256("loophole/pq/v1/tag" || S || K || keccak256(c))[0]   (audit 1296 M-1)
            view_tag_legacy = s_h[0] (payments made before 1296; the receiver accepts either tag)
  memo:     key = keccak256("loophole/memo/v1" || K || S), nonce = keccak256(c)[:24], XChaCha20-Poly1305(pad(note)), pad = note || 0x80 || 0.. to 64/128/256
  st3:      docs/pq-seed-v3.md sections 3, 3a, 5: m (32 bytes), d = keccak256("loophole/st3/mlkem-d" || m || account), z likewise "mlkem-z";
            spend3/view3 = keccak256("loophole/st3/spend"|"view" || m || rs) mod n (0 -> 1); payload = 0x03 || spendPub || viewPub || ek;
            checksum = keccak256("loophole/st3/checksum" || u8(len(chain)) || chain || payload)[:4]; link = "st3:<chain>:" + b64url(payload || checksum);
            fingerprint = keccak256("loophole/st3/fp" || payload)[:10] hex in groups of 4; phrase = 24 BIP-39 English words over m || keccak256("loophole/st3/phrase" || m)[0]
            Vectors are appended to the same list with "kind": "st3" (the st2 entries above are unchanged).
"""
import base64, json
from coincurve import PrivateKey, PublicKey
from eth_hash.auto import keccak
from kyber_py.ml_kem import ML_KEM_768
from Crypto.Cipher import ChaCha20_Poly1305

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def addr_of(pub: PublicKey) -> str:
    return "0x" + keccak(pub.format(compressed=False)[1:])[-20:].hex()


def keys_from_rs(rs: bytes):
    d = lambda t: ((int.from_bytes(keccak(rs + t.encode()), "big") % N) or 1).to_bytes(32, "big")
    spend, view = d("deepyield-stealth/spend/v1"), d("deepyield-stealth/view/v1")
    ek, dk = ML_KEM_768._keygen_internal(keccak(rs + b"deepyield-stealth/mlkem-d/v1"), keccak(rs + b"deepyield-stealth/mlkem-z/v1"))
    return spend, view, ek, dk


def pad(note: str) -> bytes:
    b = note.encode()
    assert len(b) <= 255
    size = next(x for x in (64, 128, 256) if x >= len(b) + 1)
    return b + b"\x80" + b"\x00" * (size - len(b) - 1)


def unpad(p: bytes) -> str:
    q = p.rstrip(b"\x00")
    assert q.endswith(b"\x80")
    return q[:-1].decode()


def tag_of(S: bytes, K: bytes, c: bytes) -> str:
    return "0x%02x" % keccak(b"loophole/pq/v1/tag" + S + K + keccak(c))[0]


def sender(spend_pub: bytes, view_pub: bytes, ek: bytes, eph_priv: bytes, m: bytes, note: str):
    S = PublicKey(view_pub).multiply(eph_priv).format(compressed=True)
    K, c = ML_KEM_768._encaps_internal(ek, m)
    sh = keccak(b"loophole/pq/v1" + S + K + keccak(c))
    P = PublicKey.combine_keys([PublicKey(spend_pub), PrivateKey(sh).public_key])
    memo = b""
    if note:
        memo = ChaCha20_Poly1305.new(key=keccak(b"loophole/memo/v1" + K + S), nonce=keccak(c)[:24]).encrypt_and_digest(pad(note))
        memo = memo[0] + memo[1]
    eph_pub = PrivateKey(eph_priv).public_key.format(compressed=True)
    return {"stealth": addr_of(P), "eph": "0x" + (eph_pub + c + memo).hex(), "view_tag": tag_of(S, K, c),
            "view_tag_legacy": "0x%02x" % sh[0], "S": "0x" + S.hex(), "ss": "0x" + K.hex(), "sh": "0x" + sh.hex()}


def receiver(spend: bytes, view: bytes, dk: bytes, blob: bytes, tag: str = None):
    """Returns None when a tag is given and it matches neither the new nor the legacy tag."""
    eph, c, memo = blob[:33], blob[33:1121], blob[1121:]
    S = PublicKey(eph).multiply(view).format(compressed=True)
    K = ML_KEM_768.decaps(dk, c)
    sh = keccak(b"loophole/pq/v1" + S + K + keccak(c))
    if tag is not None and tag not in (tag_of(S, K, c), "0x%02x" % sh[0]):
        return None
    priv = ((int.from_bytes(spend, "big") + int.from_bytes(sh, "big")) % N).to_bytes(32, "big")
    note = None
    if memo:
        note = unpad(ChaCha20_Poly1305.new(key=keccak(b"loophole/memo/v1" + K + S), nonce=keccak(c)[:24]).decrypt_and_verify(memo[:-16], memo[-16:]))
    return addr_of(PrivateKey(priv).public_key), "0x" + priv.hex(), tag_of(S, K, c), note


def st3_keys(m: bytes, rs: bytes, account: bytes):
    d, z = keccak(b"loophole/st3/mlkem-d" + m + account), keccak(b"loophole/st3/mlkem-z" + m + account)
    ek, dk = ML_KEM_768._keygen_internal(d, z)
    f = lambda t: ((int.from_bytes(keccak(t + m + rs), "big") % N) or 1).to_bytes(32, "big")
    return f(b"loophole/st3/spend"), f(b"loophole/st3/view"), ek, dk, d, z


def st3_link(chain: str, payload: bytes) -> str:
    c = chain.encode()
    cs = keccak(b"loophole/st3/checksum" + bytes([len(c)]) + c + payload)[:4]
    return "st3:" + chain + ":" + base64.urlsafe_b64encode(payload + cs).decode().rstrip("=")


def ek_ok(ek: bytes) -> bool:
    """FIPS 203 7.2 modulus check, written from the spec: ByteDecode12 then compare with q."""
    for i in range(0, 1152, 3):
        a = ek[i] | ((ek[i + 1] & 15) << 8); b = (ek[i + 1] >> 4) | (ek[i + 2] << 4)
        if a >= 3329 or b >= 3329: return False
    return True


def set_coef(ek: bytes, j: int, v: int) -> bytes:
    """Set 12-bit coefficient j (0..767) of ek[0:1152] to v."""
    b = bytearray(ek); i = (j // 2) * 3
    if j % 2 == 0: b[i] = v & 255; b[i + 1] = (b[i + 1] & 0xF0) | (v >> 8)
    else: b[i + 1] = (b[i + 1] & 0x0F) | ((v & 15) << 4); b[i + 2] = v >> 4
    return bytes(b)


def seed_clash(m: bytes) -> bool:
    """Audit 1302 L-13 / 1304 I-5: the phrase of m would also pass the BIP-39 checksum (SHA-256(m)[0] == our check byte, 1 in 256).
    Such an m is never created (draw again) and such a phrase is refused at restore, so a wallet seed is always refused."""
    import hashlib
    return hashlib.sha256(m).digest()[0] == keccak(b"loophole/st3/phrase" + m)[0]


def phrase(m: bytes, words) -> str:
    bits = "".join(format(x, "08b") for x in m + bytes([keccak(b"loophole/st3/phrase" + m)[0]]))
    return " ".join(words[int(bits[i:i + 11], 2)] for i in range(0, 264, 11))


def st3_vectors():
    import os
    words = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "web", "vendor", "bip39-english.txt")).read().split()
    assert len(words) == 2048
    out = []
    for i, (chain, note) in enumerate([("base", "st3 invoice"), ("rh", ""), ("base", "")]):
        m = keccak(b"st3 vector m %d" % i); rs = keccak(b"st3 vector rs a %d" % i) + keccak(b"st3 vector rs b %d" % i)
        account = keccak(b"st3 vector account %d" % i)[-20:]
        spend, view, ek, dk, d, z = st3_keys(m, rs, account)
        assert ek_ok(ek)
        assert not seed_clash(m), "a reference vector whose phrase passes BIP-39"      # 1304 I-5
        sp, vp = PrivateKey(spend).public_key.format(compressed=True), PrivateKey(view).public_key.format(compressed=True)
        payload = b"\x03" + sp + vp + ek
        eph_priv, km = keccak(b"st3 vector eph %d" % i), keccak(b"st3 vector kem m %d" % i)
        s = sender(sp, vp, ek, eph_priv, km, note)
        st, priv, tag, got = receiver(spend, view, dk, bytes.fromhex(s["eph"][2:]), s["view_tag"])
        assert st == s["stealth"] and (got or "") == note
        bad_first, bad_last = set_coef(ek, 0, 3329), set_coef(ek, 767, 4095)
        assert not ek_ok(bad_first) and not ek_ok(bad_last) and ek_ok(set_coef(ek, 767, 3328))
        out.append({"kind": "st3", "chain": chain, "m": "0x" + m.hex(), "rs": "0x" + rs.hex(), "account": "0x" + account.hex(),
                    "d": "0x" + d.hex(), "z": "0x" + z.hex(), "spend_priv": "0x" + spend.hex(), "view_priv": "0x" + view.hex(),
                    "kem_pub_keccak": "0x" + keccak(ek).hex(), "kem_secret_keccak": "0x" + keccak(dk).hex(),
                    "link": st3_link(chain, payload), "fingerprint": " ".join(keccak(b"loophole/st3/fp" + payload).hex()[:20][j:j + 4] for j in range(0, 20, 4)),
                    "phrase": phrase(m, words),
                    "link_bad_coef_first": st3_link(chain, b"\x03" + sp + vp + bad_first), "link_bad_coef_last": st3_link(chain, b"\x03" + sp + vp + bad_last),
                    "link_coef_3328_ok": st3_link(chain, b"\x03" + sp + vp + set_coef(ek, 767, 3328)),
                    "eph_priv": "0x" + eph_priv.hex(), "kem_m": "0x" + km.hex(), "memo": note, "stealth_priv": priv, **s})
    return out


def main():
    out = []
    notes = ["", "invoice 42", "x" * 63, "é" * 60 + "ü", "n" * 255]
    for i, note in enumerate(notes):
        rs = keccak(b"pq vector rs a %d" % i) + keccak(b"pq vector rs b %d" % i)
        spend, view, ek, dk = keys_from_rs(rs)
        sp, vp = PrivateKey(spend).public_key.format(compressed=True), PrivateKey(view).public_key.format(compressed=True)
        eph_priv = keccak(b"pq vector eph %d" % i)
        m = keccak(b"pq vector kem m %d" % i)
        s = sender(sp, vp, ek, eph_priv, m, note)
        st, priv, tag, got = receiver(spend, view, dk, bytes.fromhex(s["eph"][2:]), s["view_tag"])
        assert st == s["stealth"] and tag == s["view_tag"] and (got or "") == note, "self-check failed"
        assert receiver(spend, view, dk, bytes.fromhex(s["eph"][2:]), s["view_tag_legacy"])[0] == st, "legacy tag not accepted"
        assert len(bytes.fromhex(s["eph"][2:])) in (1121, 1121 + 80, 1121 + 144, 1121 + 272)
        out.append({"rs": "0x" + rs.hex(), "spend_priv": "0x" + spend.hex(), "view_priv": "0x" + view.hex(),
                    "kem_pub_keccak": "0x" + keccak(ek).hex(), "kem_secret_keccak": "0x" + keccak(dk).hex(),
                    "meta_v2": "st2:rh:" + base64.urlsafe_b64encode(sp + vp + ek).decode().rstrip("="),
                    "eph_priv": "0x" + eph_priv.hex(), "kem_m": "0x" + m.hex(), "memo": note,
                    "stealth_priv": priv, **s})
    out += st3_vectors()
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
