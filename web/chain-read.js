/* Reads straight from the chain's JSON-RPC (audit 1098 M-2, L-4): balances, authorization state, receipts and the events that prove a payment.
   Nothing here talks to our indexer/API, so the operator never learns which stealth addresses belong together, and a hostile API cannot
   invent a "Done". `rpc(method, params)` -> result (throws on an RPC error); `batch([[method, params], ...])` -> results (same order). No DOM. */
import { keccak_256 } from "./vendor/noble.js";

const enc = s => new TextEncoder().encode(s);
const hexOf = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
export const topic = sig => "0x" + hexOf(keccak_256(enc(sig)));
export const TRANSFER_TOPIC = topic("Transfer(address,address,uint256)");
export const PAID_TOPIC = topic("Paid(address,address,uint256)");           // StealthPay: Paid(stealthAddress indexed, token indexed, amount)
export const AUTH_USED_TOPIC = topic("AuthorizationUsed(address,bytes32)");   // EIP-3009: AuthorizationUsed(authorizer indexed, nonce indexed)
/** One row per stealth address (a verified one wins), but b0 = the EARLIEST block over every announcement of that address seen in the scan, verified or not, never the kept row's block alone:
 *  the hop counter scan starts there, so an undercount is impossible. Block 0 / unreadable = unknown (b0 null -> the scan falls back to the chain's pay-contract start); unknown is ABSORBING (audit 1180 M-1):
 *  once any row of the address has an unknown block b0 stays null, a later known block never replaces it. */
/** StealthPay v5 (docs/stealthpay-v5.md): one address can now hold several announcements through our contract (each from another payer, e.g. a
 *  third party's dust next to the real payment). The kept row is still one per address (balances and withdraws are per address); every other
 *  announcement of it is listed in `also` (tx, block, token, amount, memo, v, pq) and every payer seen is in `payers`, so the page can show all of
 *  them and refuse a withdraw to ANY of the payers, not only the one of the kept row. Same tx seen twice (a history page and the tail) counts once. */
/** audit 1302 L-2: one announcement = one index row id (history pages and the tail share the ids); without an id (tests, old callers) the tx. Two announcements
 *  of one address in ONE transaction are two entries (the old "same tx = same announcement" rule dropped the second one). */
const aidOf = r => r.id != null && r.id !== "" && Number.isInteger(Number(r.id)) ? "#" + Number(r.id) : "tx:" + String(r.tx || "").toLowerCase();
const alsoOf = r => ({ aid: r.aid || aidOf(r), tx: r.tx, block: r.block, token: r.token, amount: r.amount, memo: r.memo ?? null, memoError: !!r.memoError, v: !!r.v, pq: !!r.pq, payer: r.payer || null });
/** audit 1302 L-2: the kept (headline) row is the verified announcement of the LARGEST amount (same coin), not the earliest one: a dust payment mined first no longer
 *  takes the headline, the transaction link and the note slot. Different coins are not compared (the earlier stays). */
const betterRow = (a, b) => {
  if (!!a.v !== !!b.v) return !!a.v;
  const ta = String(a.token || "").toLowerCase(), tb = String(b.token || "").toLowerCase();
  return ta === tb && typeof a.amount === "bigint" && typeof b.amount === "bigint" && a.amount > b.amount;
};
export const foldRow = (rows, byStealth, rec) => {
  const sk = rec.stealth.toLowerCase(), at = byStealth.get(sk), b = Number(rec.block), blk = Number.isInteger(b) && b > 0 ? b : null;
  rec.aid = aidOf(rec);
  if (at === undefined) { rec.b0 = blk; rec.also = []; rec.payers = rec.payer ? [rec.payer] : []; byStealth.set(sk, rows.length); rows.push(rec); return; }
  const p = rows[at], b0 = p.b0 == null || blk == null ? null : Math.min(p.b0, blk);
  const payers = [...(p.payers || [])]; if (rec.payer && !payers.some(x => x.toLowerCase() === rec.payer.toLowerCase())) payers.push(rec.payer);
  const also = p.also || [], seen = p.aid === rec.aid || also.some(a => a.aid === rec.aid);      // the same announcement seen twice (a history page and the tail)
  if (!seen) {
    if (betterRow(rec, p)) { rec.also = [...also, alsoOf(p)]; rows[at] = rec; }      // a verified row wins (1159 M-1), then the larger amount (1302 L-2)
    else p.also = [...also, alsoOf(rec)];
  }
  rows[at].b0 = b0; rows[at].payers = payers;
};
export const FETCH_TIMEOUT_MS = 15000;
export const timeoutSignal = (ms = FETCH_TIMEOUT_MS) => {     // 1101 L-5: no chain/API fetch may hang forever. 1109 I-3: old browsers (no AbortSignal.timeout) get an AbortController + timer instead of no timeout at all
  if (typeof AbortSignal !== "undefined" && AbortSignal.timeout) return AbortSignal.timeout(ms);
  if (typeof AbortController === "undefined") return undefined;
  const c = new AbortController(); setTimeout(() => c.abort(), ms); return c.signal;
};
/** audit 1296 M-4: wait before retry i (0-based) of a busy indexer answer: Retry-After (1..10 s) x (1 + i/2), at most 12 s, times jitter 0.5..1.5
 *  (rnd in [0,1)), so many scanners do not retry in step. The caller stops when its total budget (>= 60 s) would be passed. */
export const retryDelayMs = (i, retryAfter, rnd) => Math.round(Math.min(12, Math.min(10, Math.max(1, retryAfter || 1)) * (1 + i / 2)) * 1000 * (0.5 + rnd));
export const SCAN_RETRY_BUDGET_MS = 75000;
/** audit 1296 M-4 / I-4: is this error worth a retry? Busy (503/429), or no answer at all (network error, our own timeout). */
export const retryable = e => !!e && (e.status === 503 || e.status === 429 || e.status === 502 || e.status === 504 ||      // audit 1298 L-12: an indexer restart (502) or the proxy timeout (504) of an idempotent GET
  (e.status == null && ["TypeError", "TimeoutError", "AbortError"].includes(e.name)));
/** audit 1296 I-4 / L-6: checks one /announcements answer against the request: rows is an array, next is an integer that grows when rows
 *  came back (never below since), and a tail that names a chain names this one. Returns null when fine, else the reason. */
export function annAnswerProblem(d, since, chainKey) {
  if (!d || !Array.isArray(d.rows)) return "bad announcements answer";
  if (d.chain != null && d.chain !== chainKey) return "the index answered for another chain (" + String(d.chain).slice(0, 20) + ")";
  if (d.rows.length && !(Number.isSafeInteger(d.next) && d.next > since)) return "bad announcements answer (next does not advance)";
  if (!d.rows.length && d.next != null && !(Number.isSafeInteger(d.next) && d.next >= since)) return "bad announcements answer (next)";
  return null;
}
export const ETH_TOKEN = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";      // the sentinel StealthPay uses for native payments (metadata selector 0xeeeeeeee)
const isAddr = a => /^0x[0-9a-fA-F]{40}$/.test(a || ""), isHash = h => /^0x[0-9a-fA-F]{64}$/.test(h || "");
const pad = a => a.toLowerCase().replace(/^0x/, "").padStart(64, "0");
const word = x => /^0x[0-9a-fA-F]{1,64}$/.test(x) ? BigInt(x) : (() => { throw new Error("unexpected RPC answer"); })();
const topicAddr = t => typeof t === "string" && /^0x0{24}[0-9a-fA-F]{40}$/.test(t) ? "0x" + t.slice(26).toLowerCase() : null;

/** Balances of many addresses: { token units, native } per lowercase address, read from the chain (one batch if the RPC allows it). */
export async function getBalances(batch, token, addrs) {
  const calls = []; for (const a of addrs) { if (!isAddr(a)) throw new Error("bad address"); calls.push(["eth_call", [{ to: token, data: "0x70a08231" + pad(a) }, "latest"]], ["eth_getBalance", [a, "latest"]]); }
  const res = calls.length ? await batch(calls) : [];
  if (!Array.isArray(res) || res.length !== calls.length) throw new Error("unexpected RPC batch answer");
  const out = new Map();
  addrs.forEach((a, i) => out.set(a.toLowerCase(), { usdc: word(res[2 * i]), eth: word(res[2 * i + 1]) }));
  return out;
}
/** JSON-RPC batch over fetch with strict validation; any irregularity throws so the caller can fall back to single calls. */
export async function fetchBatch(fetchFn, url, calls) {
  const body = calls.map(([method, params], i) => ({ jsonrpc: "2.0", id: i + 1, method, params }));
  const r = await fetchFn(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: timeoutSignal() });
  if (!r.ok) throw new Error("rpc " + r.status);
  const j = await r.json(); if (!Array.isArray(j) || j.length !== calls.length) throw new Error("unexpected RPC batch answer");
  const out = new Array(calls.length);
  for (const x of j) { if (!x || !Number.isInteger(x.id) || x.id < 1 || x.id > calls.length || out[x.id - 1] !== undefined || x.error || x.result === undefined || x.result === null) throw new Error("bad RPC batch entry"); out[x.id - 1] = x.result; }
  return out;
}
const AUTH_STATE = "0xe94a0102";          // authorizationState(address,bytes32)
/** Is this EIP-3009 authorization (authorizer, nonce) used (or cancelled) on the token? */
export async function authorizationUsed(rpc, token, authorizer, nonce, tag = "latest") {      // audit 1304 L-7: `tag` = a block number (hex) reads the state AT that block, never an endpoint's older "latest"
  if (!isAddr(authorizer) || !isHash(nonce)) throw new Error("bad authorization");
  return word(await rpc("eth_call", [{ to: token, data: AUTH_STATE + pad(authorizer) + nonce.slice(2).toLowerCase() }, tag])) !== 0n;
}
/** The receipt of `hash`, validated against the hash we asked for; null while not mined. */
export async function fetchReceipt(rpc, hash) {
  if (!isHash(hash)) throw new Error("bad transaction hash");
  const r = await rpc("eth_getTransactionReceipt", [hash]);
  if (r === null || r === undefined) return null;
  if (!r || String(r.transactionHash || "").toLowerCase() !== hash.toLowerCase() || !Array.isArray(r.logs) || (r.status !== "0x1" && r.status !== "0x0")) throw new Error("unexpected receipt from the RPC");
  return { hash: hash.toLowerCase(), ok: r.status === "0x1", logs: r.logs, from: String(r.from || "").toLowerCase(), block: r.blockNumber };
}
/** A successful ERC-20 Transfer(token, from?, to, value) is in the receipt. Leave `from` null to accept any sender. */
export const hasTransfer = (rc, { token, from = null, to, value = null }) => !!rc && rc.ok && rc.logs.some(l => l && String(l.address).toLowerCase() === token.toLowerCase() && Array.isArray(l.topics) && l.topics.length === 3 &&
  String(l.topics[0]).toLowerCase() === TRANSFER_TOPIC && (from === null || topicAddr(l.topics[1]) === from.toLowerCase()) && topicAddr(l.topics[2]) === to.toLowerCase() && (value === null || (/^0x[0-9a-fA-F]{1,64}$/.test(l.data) && BigInt(l.data) === BigInt(value))));
/** The token emitted AuthorizationUsed(authorizer, nonce) in this receipt: binds a receipt to ONE signed request, so an earlier identical transfer cannot stand in for it (1101 L-1). */
export const hasAuthUsed = (rc, { token, authorizer, nonce }) => !!rc && rc.ok && rc.logs.some(l => l && String(l.address).toLowerCase() === token.toLowerCase() && Array.isArray(l.topics) && l.topics.length === 3 &&
  String(l.topics[0]).toLowerCase() === AUTH_USED_TOPIC && topicAddr(l.topics[1]) === authorizer.toLowerCase() && String(l.topics[2]).toLowerCase() === String(nonce).toLowerCase());
/** StealthPay's Paid(stealth, token, amount) for this stealth address (token = the ERC-20, or ETH_TOKEN for native; amount optional). */
export const hasPaid = (rc, { stealthPay, stealth, token = null, amount = null }) => !!rc && rc.ok && rc.logs.some(l => l && String(l.address).toLowerCase() === stealthPay.toLowerCase() && Array.isArray(l.topics) && l.topics.length === 3 &&
  String(l.topics[0]).toLowerCase() === PAID_TOPIC && topicAddr(l.topics[1]) === stealth.toLowerCase() && (token === null || topicAddr(l.topics[2]) === token.toLowerCase()) && (amount === null || (/^0x[0-9a-fA-F]{1,64}$/.test(l.data) && BigInt(l.data) === BigInt(amount))));
/** Recent logs (last `span` blocks) of one address and topic list: how a request whose answer was lost is matched to its transaction. */
export async function recentLogs(rpc, { address, topics, span = 5000 }) {
  const tip = Number(word(await rpc("eth_blockNumber", [])));
  const get = async sp => { const r = await rpc("eth_getLogs", [{ address, topics, fromBlock: "0x" + Math.max(0, tip - sp).toString(16), toBlock: "0x" + tip.toString(16) }]); if (!Array.isArray(r)) throw new Error("unexpected logs answer"); return r; };
  let r; try { r = await get(span); } catch (e) { if (span <= 5000) throw e; r = await get(5000); }      // 1130 L-2: a node that refuses the wide range still gets the old 5000-block one
  return r.filter(l => l && isHash(l.transactionHash));
}
/** 1130 L-2: how many blocks back to look for an authorization signed with `validBefore` (it was signed 3600 s before that, plus a margin). Assumes up to 4 blocks/s, never less than 5000, at most 200000. */
export function logSpanSince(validBeforeSec, nowSec = Math.floor(Date.now() / 1000), lifeSec = 3600) {
  const elapsed = Math.max(0, nowSec - (Number(validBeforeSec) - lifeSec)) + 120;
  return Math.min(200000, Math.max(5000, Math.ceil(elapsed * 4)));
}
/** audit 1302 M-1: the log filter that finds the transaction of ONE signed EIP-3009 authorization: AuthorizationUsed(authorizer, nonce) of the token. A gasless
 *  payment whose answer was lost is found by the payer's own authorization, never by "the last Paid(stealth)": with StealthPay v5 anyone can add a later Paid for the address. */
export const authUsedFilter = (token, authorizer, nonce, validBeforeSec) => ({ address: token, topics: [AUTH_USED_TOPIC, "0x" + String(authorizer).toLowerCase().replace(/^0x/, "").padStart(64, "0"), String(nonce).toLowerCase()], span: logSpanSince(validBeforeSec) });
/** Wait for the final receipt of `hash` on the chain. `expect(receipt)` must be true for a success, otherwise a mined transaction does not count as the thing we wanted.
 *  A replacement hash offered by the API (`follow()` -> hash) is polled only if the chain says it came from the same sender with the same nonce as the original transaction.
 *  -> { ok, hash } ; throws on timeout. */
export async function waitFinal(rpc, hash, { expect = null, follow = null, sleep = ms => new Promise(r => setTimeout(r, ms)), tries = 60, everyMs = 2000, confirmations = 1 } = {}) {
  let orig = null, lastErr = null; const first = hash, polled = [hash];             // 1101 L-4: the original stays polled after a replacement is followed (it may still be the one that mines)
  const tx = async h => { const t = await rpc("eth_getTransactionByHash", [h]); return t && String(t.hash || "").toLowerCase() === h.toLowerCase() ? { from: String(t.from).toLowerCase(), nonce: String(t.nonce) } : null; };
  for (let i = 0; i < tries; i++) {
    for (const h of polled) {
      let rc = null; try { rc = await fetchReceipt(rpc, h); } catch (e) { lastErr = e; continue; }     // 1109 L-4: one failed poll out of 60 must not end the wait
      if (rc && confirmations > 1) {        // 1109 I-8: "Done" only once the block is `confirmations` deep (a reorg could still revert the first inclusion)
        try { const bn = Number(word(await rpc("eth_blockNumber", []))), blk = Number(BigInt(rc.block)); if (!(bn - blk + 1 >= confirmations)) rc = null; } catch (e) { lastErr = e; rc = null; }
      }
      if (rc) { if (!rc.ok) return { ok: false, hash: rc.hash, block: rc.block }; if (expect && !expect(rc)) return { ok: false, hash: rc.hash, unexpected: true, block: rc.block }; return { ok: true, hash: rc.hash, receipt: rc }; }      // 1304 L-7: block of the mined receipt
    }
    if (!orig) orig = await tx(first).catch(() => null);
    if (follow && i % 3 === 2 && orig) {
      const nh = await follow().catch(() => null);
      if (isHash(nh) && !polled.some(h => h.toLowerCase() === nh.toLowerCase())) { const t = await tx(nh).catch(() => null); if (t && t.from === orig.from && t.nonce === orig.nonce) polled.push(nh); }   // 1098 L-4: same sender AND nonce, checked on chain
    }
    await sleep(everyMs);
  }
  throw new Error("not mined yet: " + first + (lastErr ? " (last read error: " + ((lastErr && lastErr.message) || lastErr) + ")" : ""));
}
