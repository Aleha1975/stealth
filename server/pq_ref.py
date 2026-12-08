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
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
