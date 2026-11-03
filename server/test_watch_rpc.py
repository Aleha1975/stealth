#!/usr/bin/env python3
"""Offline test of the RPC probe of stealth_watch.py (3 tiny local http.server endpoints, no network): all up, one down, two down, wrong chainId, lagging endpoint, alert/recovered through main(). Run: python3 -B server/test_watch_rpc.py"""
import http.server, json, os, sys, tempfile, threading, importlib

HERE = os.path.dirname(os.path.abspath(__file__))
ok = fail = 0


def check(name, cond):
    global ok, fail
    if cond: ok += 1
    else: fail += 1; print("FAIL", name)


class Node:
    """A fake JSON-RPC endpoint on 127.0.0.1: block, chain id, mode ("ok" | "down" -> HTTP 500)."""
    def __init__(self, block=1000, cid=4663):
        self.block, self.cid, self.mode = block, cid, "ok"
        me = self
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if me.mode == "down": self.send_response(500); self.end_headers(); return
                r = {"eth_blockNumber": hex(me.block), "eth_chainId": hex(me.cid)}[req["method"]]
                b = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": r}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]


nodes = [Node(), Node(), Node()]
tmp = tempfile.mkdtemp()
os.environ["STEALTH_WATCH_STATE"] = os.path.join(tmp, "state.json")
os.environ["STEALTH_WATCH_RPCS_rh"] = ",".join(n.url for n in nodes)
sys.path.insert(0, HERE); sw = importlib.import_module("stealth_watch")
CH = {"id": 4663, "rpcs": ["http://127.0.0.1:9"]}                      # the chains.json fallback is NOT used while the env var is set


def probe(): st = {}; return sw.check_rpcs("rh", CH, st), st


p, st = probe()
check("all up: no rpc alert", not p)
check("all up: latency/status of every endpoint is in the state", len(st["rpc"]["rh"]) == 3 and all(r["ok"] and r["ms"] >= 0 and r["block"] == 1000 and r["at"] for r in st["rpc"]["rh"].values()))
nodes[2].mode = "down"; p, st = probe()
check("one down: only the lower-priority key", list(p) == ["rh:rpc-one-down"] and "lower priority" in p["rh:rpc-one-down"])
check("one down: the dead endpoint is recorded not ok with its error", sum(1 for r in st["rpc"]["rh"].values() if not r["ok"] and r["err"]) == 1)
nodes[1].mode = "down"; p, st = probe()
check("two down: rpc-endpoints (1 of 3 answers), no one-down key", list(p) == ["rh:rpc-endpoints"] and "only 1 of 3" in p["rh:rpc-endpoints"])
nodes[1].mode = nodes[2].mode = "ok"; nodes[1].cid = 1; p, st = probe()
check("wrong chainId counts as down (one-down key, error names the chain id)", list(p) == ["rh:rpc-one-down"] and "chainId 1" in p["rh:rpc-one-down"])
nodes[2].cid = 1; p, st = probe()
check("wrong chainId on two endpoints -> rpc-endpoints", list(p) == ["rh:rpc-endpoints"])
nodes[1].cid = nodes[2].cid = 4663; nodes[2].block = 1000 - 101; p, st = probe()
check("lagging endpoint 101 blocks behind -> rpc-spread", list(p) == ["rh:rpc-spread"] and "101 blocks" in p["rh:rpc-spread"])
nodes[2].block = 1000 - 100; p, st = probe()
check("exactly 100 blocks apart is still fine", not p)
nodes[2].block = 1000; nodes[2].mode = "down"; nodes[1].block = 1000 - 500; p, st = probe()
check("a down endpoint does not feed the spread; the lagging one does", set(p) == {"rh:rpc-one-down", "rh:rpc-spread"})
nodes[1].block = 1000; nodes[2].mode = "ok"
del os.environ["STEALTH_WATCH_RPCS_rh"]; CH2 = {"id": 4663, "rpcs": [nodes[0].url, nodes[1].url]}; st = {}
check("no env var: chains.json rpcs are probed", not sw.check_rpcs("rh", CH2, st) and len(st["rpc"]["rh"]) == 2)
nodes[1].mode = "down"
check("two configured, one down: fewer than 2 answer -> rpc-endpoints", list(sw.check_rpcs("rh", CH2, {})) == ["rh:rpc-endpoints"])
check("one configured and up: no alert (cannot ask for two)", not sw.check_rpcs("rh", {"id": 4663, "rpcs": [nodes[0].url]}, {}))
nodes[0].mode = "down"
check("one configured and down: rpc-endpoints", list(sw.check_rpcs("rh", {"id": 4663, "rpcs": [nodes[0].url]}, {})) == ["rh:rpc-endpoints"])
nodes[0].mode = nodes[1].mode = "ok"

# main(): the existing alert / repeat / recovered mechanism carries the new keys (indexer and relayer of the fake chain are not there: their own alerts are ignored)
os.environ["STEALTH_WATCH_RPCS_rh"] = ",".join(n.url for n in nodes); os.environ["STEALTH_WATCH_CHAINS"] = "rh=http://127.0.0.1:9|http://127.0.0.1:9||0.0003"
sw = importlib.reload(sw); sent = []; sw.notify = lambda text: sent.append(text)
sw.main(); n0 = len(sent)
nodes[1].mode = nodes[2].mode = "down"; sw.main()
check("main: two endpoints down -> ALERT rpc-endpoints sent", any("only 1 of 3" in t and "ALERT" in t for t in sent[n0:]))
n1 = len(sent); sw.main()
check("main: the same alert is not repeated on the next run", not any("only 1 of 3" in t for t in sent[n1:]))
nodes[1].mode = nodes[2].mode = "ok"; n2 = len(sent); sw.main()
check("main: recovered message when the endpoints are back", any("RECOVERED" in t and "only 1 of 3" in t for t in sent[n2:]))
state = json.load(open(os.environ["STEALTH_WATCH_STATE"]))
check("main: state file carries the per-endpoint results and no URL with a port", set(state["rpc"]["rh"]) == {"127.0.0.1#0", "127.0.0.1#1", "127.0.0.1#2"} and ":" not in "".join(state["rpc"]["rh"]))

print("%d passed, %d failed" % (ok, fail), flush=True)
os._exit(1 if fail else 0)
