#!/usr/bin/env python3
"""Offline test of the quantum-private scheme in stealth_indexer.py (no node, no network): decode() accepts scheme 0x4C5051 only
from our StealthPay contracts and only with the StealthPay v4 length rule; scheme 1 is unchanged; STEALTHPAY may be "v4,v3"
(first = current, the rest count like STEALTHPAY_LEGACY); a bad entry in the list stops the start. Run: python3 -B server/test_indexer_pq.py"""
import os, sys, tempfile, importlib, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
V2 = "0xc1b372731c1ee68ee89f212a05cb8ac9a7929f76"
V3 = "0xc07f54984abda1ef76dab6f602270b76a04e916d"
V4 = "0x110d64f51ba58ea3d8b32a7c104df12dbe6ebecf"
OTHER = "0x00000000000000000000000000000000000000aa"
USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
PQ = 0x4C5051
ok = fail = 0


def check(name, cond):
    global ok, fail
    if cond: ok += 1
    else: fail += 1; print("FAIL", name)


def load(sp, legacy=None):
    tmp = tempfile.mkdtemp()
    os.environ.update({"STEALTH_CHAIN": "base", "STEALTHPAY": sp, "STEALTH_DB": os.path.join(tmp, "a.db"), "STEALTH_START_BLOCK": "1"})
    if legacy: os.environ["STEALTHPAY_LEGACY"] = legacy
    else: os.environ.pop("STEALTHPAY_LEGACY", None)
    sys.path.insert(0, HERE); sys.modules.pop("stealth_indexer", None)
    return importlib.import_module("stealth_indexer")


def word(n): return "%064x" % n


def log(scheme, caller, eph_len, first=2, stealth="0x" + "11" * 20):
    eph = bytes([first]) + b"\xcd" * (eph_len - 1)
    meta = bytes.fromhex("11a9059cbb" + USDC[2:] + word(4_000_000))
    pad = lambda b: b + b"\0" * (-len(b) % 32)
    body = word(64) + word(64 + 32 + len(pad(eph))) + word(len(eph)) + pad(eph).hex() + word(len(meta)) + pad(meta).hex()
    return {"topics": ["0x" + "00" * 32, "0x" + word(scheme), "0x" + "00" * 12 + stealth[2:], "0x" + "00" * 12 + caller[2:]],
            "data": "0x" + body, "transactionHash": "0x" + "ab" * 32, "blockNumber": "0x10", "logIndex": "0x0"}


m = load(V4 + "," + V3, V2)
check("STEALTHPAY v4,v3: the first is current", m.STEALTHPAY == V4)
check("STEALTHPAY v4,v3 + LEGACY v2: all three are ours", m.PAY_CALLERS == frozenset([V4, V3, V2]))
check("scheme 1, 33 bytes, any caller: kept (unchanged)", m.decode(log(1, OTHER, 33)) is not None and m.decode(log(1, V3, 33))["scheme"] == 1)
check("scheme 1 with a PQ-sized blob: dropped", m.decode(log(1, V4, 1121)) is None)
r = m.decode(log(PQ, V4, 1121))
check("PQ from v4, 1121 bytes (no note): kept with scheme and full blob", r is not None and r["scheme"] == PQ and len(r["eph"]) == 2 + 2 * 1121 and r["view_tag"] == "0x11")
check("PQ from v4 with a note (1121+64+16 and the max 1121+272): kept", m.decode(log(PQ, V4, 1121 + 80)) is not None and m.decode(log(PQ, V4, 1121 + 272)) is not None)
check("PQ bad lengths (1122, 1121+16, 1121+273, 33): dropped", all(m.decode(log(PQ, V4, n)) is None for n in (1122, 1121 + 16, 1121 + 273, 33)))
check("PQ with a bad key prefix: dropped", m.decode(log(PQ, V4, 1121, first=4)) is None)
check("PQ from someone else (spam straight to the Announcer): dropped", m.decode(log(PQ, OTHER, 1121)) is None)
check("unknown scheme 2: dropped", m.decode(log(2, V4, 33)) is None)

m = load(V3, V2)
check("single STEALTHPAY (prod today) keeps working", m.STEALTHPAY == V3 and m.PAY_CALLERS == frozenset([V3, V2]))
check("single STEALTHPAY: scheme 1 rows unchanged", m.decode(log(1, V3, 33)) is not None)

m = load(V4 + "," + V3 + "," + V2, V2)
check("an address in both lists is counted once", m.LEGACY == [V3, V2])

env = dict(os.environ, STEALTHPAY=V4 + ",0xnope", STEALTH_DB=os.path.join(tempfile.mkdtemp(), "x.db"))
p = subprocess.run([sys.executable, "-B", "-c", "import stealth_indexer"], cwd=HERE, env=env, capture_output=True, text=True)
check("a bad entry in the STEALTHPAY list stops the start", p.returncode != 0 and "STEALTHPAY" in (p.stderr + p.stdout))
env["STEALTHPAY"] = V4 + ","
p = subprocess.run([sys.executable, "-B", "-c", "import stealth_indexer"], cwd=HERE, env=env, capture_output=True, text=True)
check("a trailing comma stops the start (empty entry)", p.returncode != 0)

# ---- audit 1295 M-3: /announcements is cut by BYTES (~1.5 MB) and the client keeps paging from next; uncached builds are bounded (503 + Retry-After)
import json, threading, urllib.request, urllib.error
m = load(V4 + "," + V3, V2); m.init_db()
c = m.db()
N_PQ = 1600                                          # 1600 full-size PQ rows: ~4.5 MB of JSON if sent in one page
for i in range(N_PQ):
    c.execute("INSERT INTO ann(block,tx,log_index,scheme,stealth,caller,eph,meta,view_tag,payer,paid) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
              (100 + i, "0x%064x" % (i + 1), 0, PQ, "0x%040x" % (i + 1), V4, "0x02" + "cd" * 1392, "0x11eeeeeeee" + "00" * 52, "0x11", None, 0))
c.commit(); c.close()
srv = m.BoundedServer(("127.0.0.1", 0), m.H); threading.Thread(target=srv.serve_forever, daemon=True).start()
def get(p):
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d%s" % (srv.server_address[1], p), timeout=30) as r: return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e: return e.code, e.read(), dict(e.headers)
st, b, _ = get("/announcements?since=0&limit=2000"); d = json.loads(b)
check("M-3 a page of full PQ rows stays under the byte cap", st == 200 and len(b) <= m.ANN_MAX_BODY + 4096 and m.ANN_MAX_BODY <= (1600 << 10))
check("M-3 the cut page is shorter than limit, says more, and next = its last id", 0 < len(d["rows"]) < 2000 and d.get("more") is True and d["next"] == d["rows"][-1]["id"])
check("M-3 rows of a cut page keep every field", all(k in d["rows"][0] for k in ("id", "block", "tx", "scheme", "stealth", "caller", "eph", "meta", "payer", "final", "verified")) and d["rows"][0]["scheme"] == PQ and len(d["rows"][0]["eph"]) == 2 + 2 * 1393)
since, seen, pages = 0, [], 0                         # the web client's loop (web/app.js scan): until an empty page or next == since
while True:
    st, b, _ = get("/announcements?since=%d&limit=2000" % since); d = json.loads(b); pages += 1
    seen += [r["id"] for r in d["rows"]]
    if not d["rows"] or d["next"] == since or pages > 50: break
    since = d["next"]
check("M-3 paging from next returns every row exactly once, in order", seen == list(range(1, N_PQ + 1)) and pages >= 4)
check("M-3 the last page is not marked more", "more" not in d)
st, b, _ = get("/announcements?since=%d&limit=10" % (N_PQ - 3)); d = json.loads(b)
check("M-3 a small page is unchanged (no cut, no more)", st == 200 and [r["id"] for r in d["rows"]] == [N_PQ - 2, N_PQ - 1, N_PQ] and "more" not in d)
old_cap = m.ANN_MAX_BODY; m.ANN_MAX_BODY = 10
st, b, _ = get("/announcements?since=5&limit=7"); d = json.loads(b)
check("M-3 one row always goes out even if it alone is above the cap (no stall)", st == 200 and [r["id"] for r in d["rows"]] == [6] and d["next"] == 6 and d.get("more") is True)
m.ANN_MAX_BODY = old_cap
held = [m._ann_build.acquire(blocking=False) for _ in range(m.ANN_MAX_INFLIGHT)]
st, b, h = get("/announcements?since=7&limit=9")
check("M-3 with ANN_MAX_INFLIGHT (%d) builds running, another uncached request gets 503 + Retry-After" % m.ANN_MAX_INFLIGHT, all(held) and m.ANN_MAX_INFLIGHT == 4 and st == 503 and h.get("Retry-After") == "1" and json.loads(b).get("error"))
m._ann_cache.clear(); m._ann_size[0] = 0
for _ in held: m._ann_build.release()
st, b, _ = get("/announcements?since=0&limit=2000")
check("M-3 the permit comes back: the next request is served", st == 200 and json.loads(b)["rows"][0]["id"] == 1)
held = [m._ann_build.acquire(blocking=False) for _ in range(m.ANN_MAX_INFLIGHT)]
st, b, _ = get("/announcements?since=0&limit=2000")
check("M-3 a cached canonical page is still served while builds are saturated", st == 200 and json.loads(b)["rows"][0]["id"] == 1)
for _ in held: m._ann_build.release()
st, _, _ = get("/head")
check("M-3 other routes are not limited by the /announcements permits", st == 200)
srv.shutdown()

print("%d passed, %d failed" % (ok, fail))
sys.exit(1 if fail else 0)
