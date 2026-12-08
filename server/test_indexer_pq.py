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


def check(name, cond, extra=""):
    global ok, fail
    if cond: ok += 1
    else: fail += 1; print("FAIL", name, extra)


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
# ---- audit 1296 M-4: fair queue instead of an immediate 503, continuation pages cached, single-flight, per-client limit, chain in the tail
import time
def get_h(p, hdr):
    rq = urllib.request.Request("http://127.0.0.1:%d%s" % (srv.server_address[1], p), headers=hdr)
    try:
        with urllib.request.urlopen(rq, timeout=30) as r: return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e: return e.code, e.read(), dict(e.headers)
def hold(n, who="holder"):
    return [m._ann_gate.enter(who + str(i), 0) for i in range(n)]
def unhold(n, who="holder"):
    for i in range(n): m._ann_gate.leave(who + str(i))
def clear_cache():
    with m._ann_lock: m._ann_cache.clear(); m._ann_size[0] = 0
check("1296 M-4 defaults: 4 builds, wait 3 s, queue 32, 2 per client", m.ANN_MAX_INFLIGHT == 4 and m.ANN_WAIT == 3.0 and m.ANN_QUEUE == 32 and m.ANN_PER_CLIENT == 2)
check("1298 M-4 two classes: 3 canonical build slots (queue 32, 2 per client) + 1 slot for everything else (queue 4, 1 per client)", m.ANN_CANON_SLOTS == 3 and m._ann_gate.free == 3 and m._ann_gate.qmax == 32 and m._ann_gate.per_max == 2
      and m._ann_other.free == 1 and m._ann_other.qmax == 4 and m._ann_other.per_max == 1)
# the FairGate mechanics below (wait, FIFO, per-client share, queue bound) are tested through the handler with BOTH classes on one gate; the split itself is tested after them
g_other0 = m._ann_other; m._ann_other = m._ann_gate
m.ANN_WAIT = 0.6
check("1296 M-4 all builds taken (gate)", hold(m.ANN_CANON_SLOTS) == [None] * m.ANN_CANON_SLOTS)
t0 = time.time(); st, b, h = get("/announcements?since=7&limit=9"); dt = time.time() - t0
check("1296 M-4 with every build taken, an uncached request WAITS (ANN_WAIT) before 503 + Retry-After", st == 503 and h.get("Retry-After") == "1" and json.loads(b).get("error") and 0.5 <= dt < 3, "%.2f" % dt)
res = {}
def later(name, p, hdr=None): res[name] = (get_h(p, hdr or {}), time.time())
th = threading.Thread(target=later, args=("w", "/announcements?since=7&limit=9")); th.start()
time.sleep(0.2); m._ann_gate.leave("holder0"); th.join()
check("1296 M-4 a waiting request is served as soon as a build slot frees (no 503)", res["w"][0][0] == 200 and json.loads(res["w"][0][1])["rows"][0]["id"] == 8)
m._ann_gate.enter("holder0", 0)
# FIFO across clients: A queued before B is admitted before B
m.ANN_WAIT = 3.0; res.clear()
ta = threading.Thread(target=later, args=("A", "/announcements?since=11&limit=9", {"X-St-Client": "10.0.0.1"})); ta.start(); time.sleep(0.15)
tb = threading.Thread(target=later, args=("B", "/announcements?since=13&limit=9", {"X-St-Client": "10.0.0.2"})); tb.start(); time.sleep(0.15)
check("1296 M-4 two clients wait in the queue", len(m._ann_gate.q) == 2)
order = []; orig_leave = m._ann_gate.leave
def rec_leave(who): order.append(who); orig_leave(who)
m._ann_gate.leave = rec_leave
orig_leave("holder0"); ta.join(); tb.join(); m._ann_gate.leave = orig_leave
check("1296 M-4 FIFO: one free slot serves the queue in arrival order (A, then B on A's slot)", order == ["10.0.0.1", "10.0.0.2"] and res["A"][0][0] == 200 and res["B"][0][0] == 200 and res["A"][1] <= res["B"][1])
m._ann_gate.enter("holder0", 0)
# per-client limit: a third concurrent request of one client is refused at once (Retry-After 2), another client still queues
res.clear(); m.ANN_WAIT = 1.0
ts = [threading.Thread(target=later, args=("c%d" % i, "/announcements?since=%d&limit=9" % (20 + i), {"X-St-Client": "10.9.9.9"})) for i in range(2)]
for t_ in ts: t_.start()
time.sleep(0.15); t0 = time.time(); st, b, h = get_h("/announcements?since=30&limit=9", {"X-St-Client": "10.9.9.9"}); dt = time.time() - t0
check("1296 M-4 per-client limit: a third concurrent request of the same client is refused at once with Retry-After 2", st == 503 and h.get("Retry-After") == "2" and dt < 0.5)
for t_ in ts: t_.join()
check("1296 M-4 the client's first two requests waited their turn (queue), not refused at once", all(res["c%d" % i][0][0] == 503 and res["c%d" % i][0][2].get("Retry-After") == "1" for i in range(2)))
check("1296 M-4 the per-client count returns to zero", m._ann_gate.per.get("10.9.9.9") is None and not m._ann_gate.q)
# queue bound
g0 = m._ann_gate; m._ann_gate = m._ann_other = m.FairGate(1, 2, 5); m._ann_gate.enter("h", 0); m.ANN_WAIT = 1.0; res.clear()
ts = [threading.Thread(target=later, args=("q%d" % i, "/announcements?since=%d&limit=9" % (40 + i), {"X-St-Client": "10.1.1.%d" % i})) for i in range(2)]
for t_ in ts: t_.start()
time.sleep(0.15); t0 = time.time(); st, _, h = get_h("/announcements?since=50&limit=9", {"X-St-Client": "10.1.1.9"}); dt = time.time() - t0
check("1296 M-4 a full queue (ANN_QUEUE) refuses at once with Retry-After 1", st == 503 and h.get("Retry-After") == "1" and dt < 0.5)
for t_ in ts: t_.join()
m._ann_gate = g0; m._ann_other = g0; unhold(m.ANN_CANON_SLOTS); m.ANN_WAIT = 3.0
check("1296 M-4 gate back to idle", m._ann_gate.free == m.ANN_CANON_SLOTS and not m._ann_gate.per and not m._ann_gate.q)
m._ann_other = g_other0
# continuation pages: the next we issued is a cache key shared by every scanner; served while every build is taken
clear_cache(); since, nexts = 0, []
while True:
    st, b, _ = get("/announcements?since=%d&limit=2000" % since); d = json.loads(b)
    if not d["rows"] or d["next"] == since: break
    since = d["next"]; nexts.append(since)
check("1296 M-4 the tail says which chain it is (L-6)", d.get("chain") == "base")
check("1296 M-4 continuation pages (since = an issued next) are cached, including the final empty one", all((n, 2000) in m._ann_cache for n in nexts) and len(nexts) >= 3)
hold(m.ANN_CANON_SLOTS); m.ANN_WAIT = 0.3
since, seen2, ok2 = 0, [], True
while True:
    st, b, _ = get("/announcements?since=%d&limit=2000" % since)
    if st != 200: ok2 = False; break
    d = json.loads(b); seen2 += [r["id"] for r in d["rows"]]
    if not d["rows"] or d["next"] == since: break
    since = d["next"]
check("1296 M-4 a second scanner walks the whole tail from the cache while every build slot is taken", ok2 and seen2 == list(range(1, N_PQ + 1)))
st, _, _ = get("/announcements?since=%d&limit=2000" % (nexts[0] + 1))
check("1298 M-4 an arbitrary (never issued) since is built in the OTHER class while every canonical slot is taken (not cached)", st == 200 and (nexts[0] + 1, 2000) not in m._ann_cache)
m._ann_other.enter("oth", 0)
st, _, _ = get("/announcements?since=%d&limit=2000" % (nexts[0] + 2))
check("1298 M-4 ... and with the other slot taken it waits and gets 503, while canonical pages still come from the cache", st == 503 and get("/announcements?since=%d&limit=2000" % nexts[0])[0] == 200)
m._ann_other.leave("oth")
hn = [0]; orig_note = m._ann_note_next; m._ann_note_next = lambda n: (hn.__setitem__(0, hn[0] + 1), orig_note(n))
get("/announcements?since=3&limit=1"); m._ann_note_next = orig_note
check("1298 L-14 a non-canonical answer does not add its next to the issued set", hn[0] == 0 and not m._ann_cacheable(4, 1) and not m._ann_cacheable(4, 2000))
unhold(m.ANN_CANON_SLOTS); m.ANN_WAIT = 3.0
# single-flight: 6 identical cacheable requests at once -> one build
clear_cache(); enters = [0]; orig_enter = m._ann_gate.enter
def counting(who, wait): enters[0] += 1; time.sleep(0.2); return orig_enter(who, wait)
m._ann_gate.enter = counting; res.clear()
ts = [threading.Thread(target=later, args=("s%d" % i, "/announcements?since=%d&limit=2000" % nexts[1])) for i in range(6)]
for t_ in ts: t_.start()
for t_ in ts: t_.join()
m._ann_gate.enter = orig_enter
check("1296 M-4 single-flight: 6 identical requests -> one build, six identical 200 answers", enters[0] == 1 and all(res["s%d" % i][0][0] == 200 for i in range(6)) and len({res["s%d" % i][0][1] for i in range(6)}) == 1 and not m._ann_flight)
# client key: only a loopback peer may name the client; the value is checked
class FakeH:
    _client = m.H._client
    def __init__(self, peer, hdr): self.client_address = (peer, 1); self.headers = hdr
check("1298 M-4/L-1 client key: loopback + X-St-Client -> IPv6 /48 or IPv4; missing/bad header -> None (no per-client share); direct IPv6 -> /48; direct IPv4 header ignored",
      FakeH("127.0.0.1", {"X-St-Client": "2001:db8:1:2"})._client() == "2001:db8:1" and FakeH("127.0.0.1", {"X-St-Client": "2001:db8:1:ff"})._client() == "2001:db8:1" and FakeH("127.0.0.1", {"X-St-Client": "10.0.0.7"})._client() == "10.0.0.7"
      and FakeH("127.0.0.1", {"X-St-Client": "a b"})._client() is None and FakeH("::1", {})._client() is None and FakeH("2001:db8:1:2:3:4:5:6", {})._client() == "2001:db8:1" and FakeH("8.8.8.8", {"X-St-Client": "1.1.1.1"})._client() == "8.8.8.8")
gN = m.FairGate(1, 3, 1)
check("1298 L-1 without a client key the gate is FIFO only: several unnamed requests queue (no shared cap of 2 for the site)", gN.enter(None, 0) is None and gN.enter(None, 0) == "wait" and not gN.per)
gN.leave(None)
check("1299 M-1 every page boundary inside the table is canonical (since=0, an old tail start, a resumed scan); boundaries past max_id are not", m._ann_cacheable(2048, 2000, 2048) and m._ann_cacheable(1024, 2000, 2048) and m._ann_cacheable(0, 2000, 2048) and m._ann_cacheable(0, 2000, 0) and not m._ann_cacheable(4096, 2000, 2048) and not m._ann_cacheable(1025, 2000, 2048))
check("1296 I-4 STEALTH_ANN_MAX_BODY is clamped to >= 64 KB", subprocess.run([sys.executable, "-B", "-c", "import stealth_indexer as s; assert s.ANN_MAX_BODY == 65536"], cwd=HERE, env=dict(os.environ, STEALTH_ANN_MAX_BODY="0"), capture_output=True).returncode == 0)
st, _, _ = get("/head")
check("M-3 other routes are not limited by the /announcements permits", st == 200)
srv.shutdown()

print("%d passed, %d failed" % (ok, fail))
sys.exit(1 if fail else 0)
