#!/usr/bin/env python3
"""Stealth watchdog: one run = one check of every chain (run each minute by stealth-watch.timer).

Per chain checks:
  indexer   GET <idx>/stealth-api/head answers; lag in blocks (chain_head - head) and age in seconds (now - ts) under thresholds
  relayer   GET <rel>/stealth-api/relay/stats answers; relayer native balance >= threshold (eth_getBalance on the chain RPC from chains.json / env)
  rpc       EVERY endpoint of the chain is probed each run, in parallel (eth_blockNumber + eth_chainId, 8 s): a wrong chainId counts as down. Per-endpoint latency/status goes to the state file (state["rpc"]).
            Alert <name>:rpc-endpoints when fewer than 2 endpoints answer correctly (a chain with one configured endpoint: when it is down); <name>:rpc-one-down (lower priority) when exactly one is down;
            <name>:rpc-spread when the answering endpoints are more than STEALTH_WATCH_RPC_SPREAD blocks apart
  log       relayer log: new lines containing "ALERT" or "reverted" since the previous run (byte offset kept in the state file)
Alerts: ONE Telegram message per run (all new problems together). The same alert key is re-sent at most once per ALERT_REPEAT_S (6 h);
when a key that was alerting is healthy again a single "recovered" message is sent. State: JSON file (atomic write).
Telegram: env TG_BOT_TOKEN / TG_CHAT_ID; without them the message goes to stdout (journal). Replace `notify()` to plug another channel.

Env:
  STEALTH_WATCH_CHAINS   "name=idx_url|relayer_url|relayer_log|min_balance_eth;name2=..."  (default: base + rh as in rh.env.example)
  STEALTH_WATCH_STATE    default /opt/stealth/data-watch/watch_state.json
  STEALTH_WATCH_MAX_LAG_BLOCKS[_<name>]  default 60 (base) / 400 (rh)      STEALTH_WATCH_MAX_AGE_S  default 120
  STEALTH_WATCH_REPEAT_S default 21600
  STEALTH_WATCH_RPCS_<name>  comma separated endpoints to probe for that chain (default: chains.json rpcs of the chain)      STEALTH_WATCH_RPC_SPREAD  default 100 blocks
Exit code is always 0 (a oneshot unit must not flap); problems are reported through notify()."""
import concurrent.futures, hashlib, json, os, re, sys, time, urllib.request
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
E = os.environ
STATE_FILE = E.get("STEALTH_WATCH_STATE", "/opt/stealth/data-watch/watch_state.json")
REPEAT_S = int(E.get("STEALTH_WATCH_REPEAT_S", str(6 * 3600)))
MAX_AGE = int(E.get("STEALTH_WATCH_MAX_AGE_S", "120"))
RPC_SPREAD = int(E.get("STEALTH_WATCH_RPC_SPREAD", "100"))         # 100 blocks = about 10 s of rh blocks (104 ms), 200 s of base blocks (2 s): a node that far behind serves stale state
RPC_PROBE_S = 8                                                    # per request; the two requests of one endpoint run one after the other, all endpoints in parallel
ALERT_TEMPLATES = ("relayer balance low", "state save failed", "nonce gap fill failed", "sanctions list is older than", "sanctions list reload failed", "sanctions list missing",
                   "receipt wait failed", "fee sent but main failed", "nonce lock deadline exceeded",
                   "state load failed", "unsure table full", "send in flight at lock deadline",
                   "fee ceiling exceeded", "stuck transaction not replaced", "wedged nonce")
LOG_TEMPLATE = re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]+Z (?:ALERT (" + "|".join(re.escape(t) for t in ALERT_TEMPLATES) + r")|reverted (?:main|fee|pay) 0x[0-9a-fA-F]{64}$)")
DEFAULT_CHAINS = ("base=http://127.0.0.1:3873|http://127.0.0.1:3874|/opt/stealth/relayer.base.log|0.0003;"
                  "rh=http://127.0.0.1:3883|http://127.0.0.1:3884|/opt/stealth/data-rh/relayer.rh.log|0.0003")


def get_json(url, timeout=8):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "stealth-watch/1"}), timeout=timeout) as r:
        return json.load(r)


def rpc(urls, method, params, timeout=10):
    last = None
    for u in urls:
        try:
            req = urllib.request.Request(u, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                         {"Content-Type": "application/json", "User-Agent": "stealth-watch/1"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                d = json.load(r)
            if "error" not in d:
                return d["result"]
            last = d["error"]
        except Exception as e:
            last = e
    raise RuntimeError(str(last)[:100])


def rpc_urls(n, ch):
    env = E.get("STEALTH_WATCH_RPCS_" + n, "")
    return list(dict.fromkeys(u.strip() for u in env.split(",") if u.strip())) or list(dict.fromkeys(ch.get("rpcs", [])))


def probe_rpc(u, want_id):
    """One endpoint: {"ok", "ms", "block", "err"}. ok only when eth_blockNumber answers a number and eth_chainId equals the chain's id."""
    t0 = time.time()
    try:
        blk = int(rpc([u], "eth_blockNumber", [], RPC_PROBE_S), 16); cid = int(rpc([u], "eth_chainId", [], RPC_PROBE_S), 16)
        ms = int((time.time() - t0) * 1000)
        if cid != want_id: return {"ok": False, "ms": ms, "block": blk, "err": "chainId %d, expected %d" % (cid, want_id)}
        return {"ok": True, "ms": ms, "block": blk, "err": None}
    except Exception as e:
        return {"ok": False, "ms": int((time.time() - t0) * 1000), "block": None, "err": str(e)[:80]}


def check_rpcs(n, ch, st):
    """Probes every endpoint of chain n, records them in st["rpc"][n] (keyed by host: a URL may carry a key and never goes to the state file or a message). Returns {alert_key: message}."""
    urls = rpc_urls(n, ch); probs = {}
    if not urls: return probs
    with concurrent.futures.ThreadPoolExecutor(len(urls)) as ex: res = list(ex.map(lambda u: probe_rpc(u, int(ch["id"])), urls))
    names = [urlparse(u).hostname or u[:30] for u in urls]; names = [x if names.count(x) == 1 else "%s#%d" % (x, i) for i, x in enumerate(names)]
    st.setdefault("rpc", {})[n] = {nm: dict(r, at=int(time.time())) for nm, r in zip(names, res)}
    up = [nm for nm, r in zip(names, res) if r["ok"]]; down = ["%s (%s)" % (nm, r["err"]) for nm, r in zip(names, res) if not r["ok"]]; need = min(2, len(urls))
    if len(up) < need: probs[n + ":rpc-endpoints"] = "[%s] only %d of %d RPC endpoints answer correctly (need %d); down: %s" % (n, len(up), len(urls), need, ", ".join(down))
    elif len(down) == 1: probs[n + ":rpc-one-down"] = "[%s] (lower priority) one RPC endpoint is down: %s; %d still answer" % (n, down[0], len(up))
    blocks = [r["block"] for r in res if r["ok"]]
    if len(blocks) > 1 and max(blocks) - min(blocks) > RPC_SPREAD:
        probs[n + ":rpc-spread"] = "[%s] RPC endpoints are %d blocks apart (max %d): %s" % (n, max(blocks) - min(blocks), RPC_SPREAD, ", ".join("%s %d" % (nm, r["block"]) for nm, r in zip(names, res) if r["ok"]))
    return probs


def notify(text):
    tok, chat = E.get("TG_BOT_TOKEN", ""), E.get("TG_CHAT_ID", "")
    if not (tok and chat):
        print("NOTIFY (no telegram configured):", text, flush=True); return
    try:
        data = json.dumps({"chat_id": chat, "text": text[:3900], "disable_web_page_preview": True}).encode()
        urllib.request.urlopen(urllib.request.Request("https://api.telegram.org/bot%s/sendMessage" % tok, data, {"Content-Type": "application/json"}), timeout=15).read()
    except Exception as e:
        print("telegram send failed:", str(e).replace(tok, "***")[:120], flush=True)
        raise


def load_state():
    try:
        return json.load(open(STATE_FILE))
    except Exception:
        return {"alerts": {}, "log_pos": {}}


def save_state(st):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f)
    os.replace(tmp, STATE_FILE)


def chain_cfg():
    out = []
    for part in E.get("STEALTH_WATCH_CHAINS", DEFAULT_CHAINS).split(";"):
        if "=" not in part: continue
        name, rest = part.split("=", 1); f = rest.split("|")
        out.append({"name": name.strip(), "idx": f[0].rstrip("/"), "rel": f[1].rstrip("/"), "log": f[2] if len(f) > 2 else "", "min_eth": float(f[3]) if len(f) > 3 else 0.0003})
    return out


def check_chain(c, st):
    """Returns {alert_key: message} for problems found now."""
    n = c["name"]; probs = {}
    ch = json.load(open(os.path.join(HERE, "chains.json"))).get(n, {})
    # indexer
    try:
        h = get_json(c["idx"] + "/stealth-api/head")
        lag = h.get("lag"); age = int(time.time()) - h["ts"] if h.get("ts") else None
        mx = int(E.get("STEALTH_WATCH_MAX_LAG_BLOCKS_" + n, E.get("STEALTH_WATCH_MAX_LAG_BLOCKS", "60" if n == "base" else "400")))
        if h.get("head") is None: probs[n + ":idx-empty"] = "[%s] indexer has no head yet" % n
        if lag is not None and lag > mx: probs[n + ":idx-lag"] = "[%s] indexer lag %d blocks (max %d), head %s" % (n, lag, mx, h.get("head"))
        if age is not None and age > MAX_AGE: probs[n + ":idx-age"] = "[%s] indexer last update %d s ago (max %d)" % (n, age, MAX_AGE)
    except Exception as e:
        probs[n + ":idx-down"] = "[%s] indexer not answering: %s" % (n, str(e)[:80])
    try: probs.update(check_rpcs(n, ch, st))
    except Exception as e: probs[n + ":rpc-probe"] = "[%s] cannot probe the RPC endpoints: %s" % (n, str(e)[:80])
    # relayer + balance
    try:
        s = get_json(c["rel"] + "/stealth-api/relay/stats")
        try:
            urls = list(dict.fromkeys([u for u in [os.environ.get(k) for k in ch.get("rpc_env", [])] + ch.get("rpcs", []) if u] + rpc_urls(n, ch)))      # the probed endpoints too: one limited endpoint no longer raises "cannot read relayer balance"
            bal = int(rpc(urls, "eth_getBalance", [s["relayer"], "latest"]), 16) / 1e18
            if bal < c["min_eth"]: probs[n + ":balance"] = "[%s] relayer %s balance %.6f ETH < %.6f" % (n, s["relayer"], bal, c["min_eth"])
        except Exception as e:
            probs[n + ":rpc"] = "[%s] cannot read relayer balance: %s" % (n, str(e)[:80])
        try:
            spent, budget = float(s["gas_spent_today_eth"]), float(s["gas_budget_eth"])
            if budget > 0 and spent >= 0.8 * budget: probs[n + ":budget"] = "[%s] daily gas budget %.0f%% used (%.6f/%.6f ETH)" % (n, 100 * spent / budget, spent, budget)
        except Exception:
            pass
    except Exception as e:
        probs[n + ":rel-down"] = "[%s] relayer not answering: %s" % (n, str(e)[:80])
    # relayer log: new ALERT / reverted lines since last run
    if c["log"] and os.path.exists(c["log"]):
        try:
            stt = os.stat(c["log"]); size = stt.st_size; pos = st["log_pos"].get(c["log"])
            inos = st.setdefault("log_ino", {}); ino = inos.get(c["log"])
            if pos is None: pos = size                       # first run: start from now
            elif pos > size: pos = 0                          # audit 1102 I-4: rotated: read the new file from its start
            elif ino is not None and ino != stt.st_ino: pos = 0   # audit 1107 I-3: a different file (rotation) that has already regrown past the old offset
            inos[c["log"]] = stt.st_ino
            with open(c["log"], "rb") as f:
                # audit 1108 I-2: copytruncate keeps the inode and a regrown file can pass the old offset: also compare a hash of the first line (once the file has one)
                first = f.read(512); nl0 = first.find(b"\n"); heads = st.setdefault("log_head", {})
                head = hashlib.sha1(first[:nl0]).hexdigest() if nl0 >= 0 else None
                if head is not None:
                    if heads.get(c["log"]) not in (None, head): pos = 0
                    heads[c["log"]] = head
                f.seek(pos); raw = f.read(256 * 1024)
                nl = raw.rfind(b"\n")                              # audit 1102 I-4: only whole lines; a partial last line is read next run
                if nl >= 0: raw = raw[:nl + 1]
                elif len(raw) < 256 * 1024: raw = b""
                chunk = raw.decode("utf8", "replace")
                st["log_pos"][c["log"]] = pos + len(raw)
            # audit 1099 M-1: only the relayer's FIXED line templates count ("<ISO time> ALERT <template> ..." / "<ISO time> reverted ..."); user-influenced text
            # is logged only as later arguments, never at the template position, and the relayer breaks up the words ALERT/reverted inside it
            bad = {}
            for l in chunk.splitlines():
                m = LOG_TEMPLATE.match(l)
                if m: bad.setdefault((m.group(1) or "reverted").strip().replace(" ", "-"), []).append(l)
            for kind, ls in bad.items():
                # one key per template: a different real alert is never swallowed by an earlier one; repeated identical alerts stay deduplicated for 6 h
                probs[n + ":log-" + kind] = "[%s] relayer log: %d new '%s' line(s); last: %s" % (n, len(ls), kind, ls[-1][:200])
        except Exception as e:
            probs[n + ":log-read"] = "[%s] cannot read relayer log: %s" % (n, str(e)[:80])
    return probs


def main():
    st = load_state(); st.setdefault("alerts", {}); st.setdefault("log_pos", {}); now = time.time()
    probs = {}
    for c in chain_cfg():
        try: probs.update(check_chain(c, st))
        except Exception as e: probs[c["name"] + ":watch"] = "[%s] watchdog error: %s" % (c["name"], str(e)[:100])
    lines = []
    for k, msg in probs.items():
        a = st["alerts"].get(k)
        if not a or now - a["sent"] >= REPEAT_S:
            lines.append("ALERT " + msg); st["alerts"][k] = {"sent": now, "first": a["first"] if a else now, "msg": msg}
        else:
            st["alerts"][k]["msg"] = msg                          # still firing, already told within 6 h
    rec = []
    for k in list(st["alerts"]):
        if k not in probs and ":log-" not in k:
            rec.append("RECOVERED " + st["alerts"].pop(k)["msg"])
        elif k not in probs:                                     # log-based alerts clear after one quiet run, no "recovered" noise
            if now - st["alerts"][k]["sent"] >= REPEAT_S: st["alerts"].pop(k)
    text = "\n".join(lines + rec)
    if text:
        try: notify("Stealth watchdog\n" + text)
        except Exception:
            # send failed: forget "sent" so the next run retries
            for k in list(st["alerts"]):
                if any(("ALERT " + st["alerts"][k]["msg"]) == l for l in lines): st["alerts"][k]["sent"] = 0
    save_state(st)
    print(time.strftime("%H:%M:%S"), "problems:", sorted(probs) or "none", flush=True)


if __name__ == "__main__":
    main()
