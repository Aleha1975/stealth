/* Hidden Zcash hop for the private withdraw: stealth USDG -> (NEAR Intents) -> ZEC t-addr of a throw-away wallet -> shield -> random delay -> Orchard -> (NEAR Intents) -> recipient.
   One resumable state machine per withdrawal, persisted in IndexedDB together with the wallet bytes. Pure helpers first, IO below.
   Keys: the hop wallet's BIP39 mnemonic = f(stealthPriv, n) (see entropyFor), so every coin is recoverable from keys the user already has.
   Accounts 0..MAX_OUT of that wallet: account i holds the funds of out-attempt i, account i+1's t-address is that attempt's refund address (no address is used twice).
   Nothing here touches the DOM. Injected: fetchFn, sleep, store, loadZjs (WebZjs), words, waitReceipt, balance, rand, onProgress. */
import { keccak, unhex, hex } from "./stealth-crypto.js";
import * as PW from "./private-withdraw.js";
import { postRelay } from "./relay-post.js";
import { hasTransfer, hasAuthUsed, timeoutSignal } from "./chain-read.js";
import { zcash as ZC, privateFee, appFeesOf, assetOf } from "./chains.js";
import * as ETH from "./eth-send.js";

export const STEPS = ["QUOTE_IN", "DEPOSIT_IN", "WAIT_T", "SHIELD", "DELAY", "QUOTE_OUT", "SEND_OUT"];
export const DONE_STEPS = new Set(["DONE", "FAILED_IN", "FAILED"]);
export const HOP_TAG = "stealth-zec-hop/v1", MAX_OUT = 3, PART_TRIES = 2, PENDING = "PENDING_DEPOSIT", T_CONFS = 3;   // T_CONFS: confirmations of the hop wallet's own t-deposit before we try to shield. The wallet policy (constructor args, 1/1 below) already allows 1; 3 blocks (~4 min) keep a shallow reorg from hitting the shield. A too-early shield only raises InsufficientFunds, which SHIELD retries (10 s pause, but every round starts with a wallet sync that takes minutes)
/** 30.10 MEASURED (Chrome headless, the shipped wasm, mainnet via ZC.lightwalletd, wallet born at tip-20 as a hop does): first sync 5.3-6.4 s; immediate repeat 0.8 s (1 account) / 1.5 s (5 accounts); repeat after +3 blocks 1.8 / 2.5 s;
 *  after +10 blocks 2.1 / 2.8 s; a wallet restored from db_to_bytes 1.0 / 1.5 s. Worst 2.8 s = 0.05 min, so SYNC_MIN is that rounded up to 0.1 min. The old figure (145-340 s, 6 min) belonged to the wasm before 938d5b6 (skip known subtree roots);
 *  the card text and this constant were never updated. Every sync() is one wallet pass; the shield step does a few and every payout part does one before its quote, all included in the times below. */
export const SYNC_MIN = 0.1;
export const STEP_MIN = { QUOTE_IN: 0.5, DEPOSIT_IN: 4, WAIT_T: 4, SHIELD: 3 + SYNC_MIN, DELAY: 6, QUOTE_OUT: 0.5 + SYNC_MIN, SEND_OUT: 8 };   // typical minutes per step (sum 26.2; the max-mode route comes to 31-35 min, see etaRangeMin)
export const ETA_MIN = Math.round(Object.values(STEP_MIN).reduce((a, b) => a + b, 0));          // for a saved state without a mode
/** Payout modes (audit H-1): the shielded balance is paid out in k parts of random size, each with its own random delay, quote and deposit.
 *  Limit (1105 L-7): the split defeats a match on ONE amount only. The parts sum to the in-leg amount minus known fees, all go to the same recipient, and the pipeline latency is
 *  near-constant, so an observer who can see both legs can still match on sum and time window, especially with few concurrent users.
 *  max = 2 parts planned at 2..6 min after the shield (owner 31.10; was 5..12). Payout parts are SENT one after the other but their swaps are NOT waited for (31.10 change; before it the second payout started only when the first swap
 *  had ended, which added ~13 min in a real run): after a part's ZEC transaction is broadcast and submitted to 1Click it is marked awaiting and the machine moves on to the next part at once. The next part's quote waits for the first part's
 *  shielded change to confirm (1 block), so the gap between the two payouts is about one block, or the planned time of part 2 when that is later; it is not a swap duration and the plan does not randomise it beyond that.
 *  Every part's swap is followed on its own (swapTick between steps, WAIT_SWAPS at the end) and the hop is DONE only when every part's swap is SUCCESS. The screen says so (ROUTE_NOTE).
 *  measured: the label shown for max. Three mainnet runs took 23:09, 25:57 and 36:07 (31.10), and most of the spread is the wait for the first payout's change, which the step constants cannot predict.
 *  fast / private are the OLD modes (up to 47 / 60 min): no longer offered, kept so that a saved hop of those modes resumes with its own plan. totalMin/totalMax: minutes from "shielded" to the LAST part's send time. */
export const MODES = { max: { kMin: 2, kMax: 2, totalMin: 2, totalMax: 6, firstMax: 2, measured: [25, 40] }, fast: { kMin: 1, kMax: 2, totalMin: 3, totalMax: 10 }, private: { kMin: 2, kMax: 3, totalMin: 8, totalMax: 15 } };
export const DEFAULT_MODE = "max";
export const modeOf = m => MODES[m] || MODES[DEFAULT_MODE];
export const accountsFor = mode => 1 + modeOf(mode).kMax * PART_TRIES;            // account 0 holds the shielded funds, every part attempt gets a fresh refund account
/** 1129 F-1: the ONE rule for how many accounts (0..n-1) of a hop wallet can hold ZEC: Return, the hidden-record pre-scan and the lost-record finder all use it. A saved state knows its own nAccts; otherwise its mode;
 *  otherwise (a lost record) the default mode. A v1 state (no mode, 4 accounts) is covered by the default's 5. */
export const scanAccts = st => (st && Number.isInteger(st.nAccts) && st.nAccts > 0 ? st.nAccts : accountsFor(st && st.mode || DEFAULT_MODE));
export const SCAN_INDEXES = 3;                                                     // transparent address indexes per account looked at (same as the Return sweep)
/** 1129 I-2: less than this (0.0001 ZEC) cannot pay its own fee, so it does not keep a card alive. */
export const HOLD_DUST = 10_000n;
export const holdsZec = rows => rows.some(x => x.transparent + x.orchard >= HOLD_DUST);
const MIN = 60_000, BASE_MIN = Object.values(STEP_MIN).reduce((a, b) => a + b, 0) - STEP_MIN.DELAY - STEP_MIN.QUOTE_OUT - STEP_MIN.SEND_OUT;
/** Minutes from "shielded" until the last of k parts is paid, parts sent one after the other: part i is sent at its time (spread evenly over `total`, the first capped by firstMax) or when the previous one ended. */
const payoutMin = (m, k, total) => { const send = STEP_MIN.QUOTE_OUT + STEP_MIN.SEND_OUT; let end = 0; for (let i = 0; i < k; i++) { let t = total * (i + 1) / k; if (i === 0 && m.firstMax) t = Math.min(t, m.firstMax); end = Math.max(t, end) + send; } return end; };
/** 1129 I-3: what the preview asks the out-leg quote about: the shielded ZEC minus the shield fee and one fee reserve PER payout part (max mode pays kMax parts, each keeps its own reserve). */
export const previewOut = (zec, mode = DEFAULT_MODE) => outAmount(zec - SHIELD_FEE - RESERVE * BigInt(modeOf(mode).kMax - 1));
/** [low, high] minutes for the whole private transfer of a mode (steps before the delay + payout of kMin parts over totalMin / of kMax parts over totalMax). */
export const etaRangeMin = mode => { const m = modeOf(mode); if (m.measured) return m.measured; return [Math.round(BASE_MIN + payoutMin(m, m.kMin, m.totalMin)), Math.round(BASE_MIN + payoutMin(m, m.kMax, m.totalMax))]; };
export const etaLabel = mode => { const [a, b] = etaRangeMin(mode), h = x => (x / 60).toFixed(1).replace(/\.0$/, ""); return b < 120 ? a + "–" + b + " min" : a < 120 ? a + " min–" + h(b) + " h" : h(a) + "–" + h(b) + " h"; };
/** Time left for an unfinished hop, in ms: rest of the current step (min 1 min) + typical time of the later steps. DELAY uses its exact end; with payout parts the parts are simulated one after the other
 *  (each waits for its own time, then needs a quote and a send). Never below 1 min while unfinished, 0 once finished. */
export function remainingMs(st, now = Date.now()) {
  const i = STEPS.indexOf(st.step === "WAIT_SWAPS" ? "SEND_OUT" : st.step); if (i < 0) return 0;
  const sm = k => STEP_MIN[k] * MIN, send = sm("QUOTE_OUT") + sm("SEND_OUT"), di = STEPS.indexOf("DELAY"), parts = Array.isArray(st.parts) ? st.parts : null;
  const stepK = STEPS[i], cur = st.step === "DELAY" && st.delayUntil ? Math.max(0, st.delayUntil - now) : Math.max(MIN, sm(stepK) - (now - (st.stepAt || now)));
  if (!parts) {
    const m = st.mode ? modeOf(st.mode) : null, dl = m ? (payoutMin(m, m.kMin, m.totalMin) + payoutMin(m, m.kMax, m.totalMax)) / 2 * MIN - send : sm("DELAY");   // plan not made yet: typical delay of the mode
    return Math.max(MIN, cur + STEPS.slice(i + 1).reduce((a, k) => a + (k === "DELAY" ? dl : sm(k)), 0));
  }
  let t = now, j = st.partIdx || 0;
  if (i < di) { t += cur + STEPS.slice(i + 1, di).reduce((a, k) => a + sm(k), 0) + sm("DELAY") + send; j++; }      // a refunded part is shielded again, waits a short delay and is sent
  else if (st.step === "DELAY") { t = Math.max(t, (parts[j] || {}).at || t) + send; j++; }
  else if (st.step === "WAIT_SWAPS") { t += cur; j = parts.length; }      // everything is sent: only the swaps are left
  else { t += cur + (st.step === "QUOTE_OUT" ? sm("SEND_OUT") : 0); j++; }
  for (; j < parts.length; j++) t = Math.max(t, parts[j].at || t) + send;
  return Math.max(MIN, t - now);
}
export const WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
export const SHIELD_FEE = 15000n, DRY_T = "t1ZeyyQnfsDVuLZNDGxsNbwpcseoFVkz5sJ";   // DRY_T: any valid t-address, used only in dry (preview) quotes
const RESERVE = 20000n, MIN_SHIELD = 20000n;       // zatoshi: kept back for the out fee (ZIP-317 ~15000) / dust threshold / shield fee
export class Halt extends Error {}                                      // stop and show: no automatic retry, the user can resume
const enc = s => new TextEncoder().encode(s), isAddr = a => /^0x[0-9a-fA-F]{40}$/.test(a || ""), isT = a => /^t1[1-9A-HJ-NP-Za-km-z]{33}$/.test(a || "");
const sha256 = async b => new Uint8Array(await crypto.subtle.digest("SHA-256", b));
const sleepMs = ms => new Promise(r => setTimeout(r, ms));

// ---------------------------------------------------------------- pure helpers
/** 32 bytes = keccak256(tag || stealthPriv). n > 0 (a second hop from the same address, e.g. after a partial withdraw) uses tag + ":" + n, so no mnemonic is ever reused. */
/** Audit 1181 M-1: the same stealth key controls the same address on every chain, so a hop wallet on another chain must not be the same wallet. Chain "rh" (and a caller that names no chain) keeps the legacy
 *  derivation EXACTLY, so every existing RH hop and its recovery are unchanged; any other chain adds its key to the tag: tag + ":" + chainKey + (n ? ":" + n : ""). A chain key is lowercase letters and digits and
 *  starts with a letter, so it can never read as a counter (legacy tags end in ":" + digits) and two derivations never share a tag. A malformed key throws: no wallet is derived from a guess. */
export const LEGACY_DERIV = "rh";
export const derivKey = chainKey => { if (chainKey == null || chainKey === LEGACY_DERIV) return undefined; if (typeof chainKey !== "string" || !/^[a-z][a-z0-9]*$/.test(chainKey)) throw new Error("bad chain key for the hop wallet"); return chainKey; };
export const entropyFor = (priv, n = 0, chainKey) => { const d = derivKey(chainKey); return keccak(Uint8Array.from([...enc(HOP_TAG + (d ? ":" + d : "") + (n ? ":" + n : "")), ...unhex(priv)])).slice(0, 32); };
/** BIP39 (English) 24 words from 32 bytes of entropy: 256 bits + first 8 bits of sha256 = 264 bits = 24 x 11. */
export async function mnemonicFromEntropy(ent, words) {
  if (ent.length !== 32 || words.length !== 2048) throw new Error("need 32 bytes and the 2048-word list");
  let bits = ""; for (const b of [...ent, (await sha256(ent))[0]]) bits += b.toString(2).padStart(8, "0");
  return Array.from({ length: 24 }, (_, i) => words[parseInt(bits.slice(i * 11, i * 11 + 11), 2)]).join(" ");
}
export const mnemonicFor = async (priv, words, n = 0, chainKey) => mnemonicFromEntropy(entropyFor(priv, n, chainKey), words);
/** Which derivation a stored hop used: a record without `deriv` is legacy (made before 1181 M-1, or on rh). A resumed or returned hop re-derives the SAME wallet it started with, whatever chain the page is on. */
export const derivOf = st => derivKey(st && st.deriv);
/** Local record key. Legacy derivation (rh, and the one hop made on Base before 1181): "<stealth>#<n>", as always. Any other derivation: "<chain>:<stealth>#<n>", so two chains never share a record. */
export const recKey = (stealth, n, chainKey) => { const d = derivKey(chainKey); return (d ? d + ":" : "") + stealth.toLowerCase() + "#" + n; };
/** BIP39 seed (PBKDF2-HMAC-SHA512, 2048 rounds, no passphrase): only needed to sign the shield PCZT. */
export async function mnemonicSeed(m) {
  const k = await crypto.subtle.importKey("raw", enc(m.normalize("NFKD")), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-512", salt: enc("mnemonic"), iterations: 2048 }, k, 512));
}
export async function loadWords(fetchFn = fetch, url = new URL("./vendor/bip39-english.txt", import.meta.url)) {
  const t = await (await fetchFn(url)).text();
  if (hex(await sha256(enc(t))).slice(2) !== WORDLIST_SHA256) throw new Error("the BIP39 word list does not match its pinned hash");
  return t.trim().split("\n");
}
/** M-5: nothing is shared between the two legs but protocol constants. No referral / user id fields exist here, and appFees (off by default, chains.js privateFee) appears on the FIRST leg only; refundTo and recipient differ per leg and per part;
 *  the quote deadline is 1 h +- 10 min of random jitter so it is no fingerprint either. The remaining links are listed in audit/zec-hop-scope.md. */
const reqOf = ({ originAsset, destAsset, amount, recipient, refundTo, dry, now = Date.now(), rand = Math.random }) => {
  if (!(amount > 0n)) throw new Error("bad amount");
  return { dry: !!dry, swapType: "EXACT_INPUT", slippageTolerance: 100, originAsset, depositType: "ORIGIN_CHAIN", destinationAsset: destAsset, amount: amount.toString(), refundTo,
    refundType: "ORIGIN_CHAIN", recipient, recipientType: "DESTINATION_CHAIN", deadline: new Date(now + 3600_000 + Math.floor((rand() - 0.5) * 1200_000)).toISOString(), confidentiality: "public" };
};
/** Fields (name=value) that two quote requests have in common; only protocol constants may show up (M-5 test). */
export const sharedFields = (a, b) => Object.keys(a).filter(k => k in b && JSON.stringify(a[k]) === JSON.stringify(b[k])).map(k => k + "=" + JSON.stringify(a[k]));
export const CONSTANT_FIELDS = new Set(["dry", "swapType", "slippageTolerance", "depositType", "refundType", "recipientType", "confidentiality"]);
/** In-leg: chain stablecoin (or ETH) -> ZEC paid to the hop's t-address; refund goes back to the stealth address. */
export function reqIn({ chain, amount, tAddr, stealth, dry, now, rand, fees = privateFee, asset, route }) {
  if (!route) throw new Error("reqIn needs the route (\"fast\" or \"max\"): it decides the fee rate");      // audit 1183 I-3: no default, so a caller that forgets it cannot charge the Maximum rate by accident
  if (!(asset === "ETH" ? chain.eth : chain.oneClick) || !isT(tAddr) || !isAddr(stealth)) throw new Error("bad address");      // asset "ETH" = the chain's native coin instead of its stablecoin
  const r = reqOf({ originAsset: assetOf(chain, asset).assetId, destAsset: ZC.assetId, amount, recipient: tAddr, refundTo: stealth, dry, now, rand }), af = appFeesOf(fees, route);
  if (af) r.appFees = af;      // the service fee (config in chains.js, off while no recipient is set; Maximum rate): FIRST leg only, so the legs still share nothing but protocol constants
  return r;
}
/** Out-leg: ZEC -> stablecoin on `dest` to the final recipient; a ZEC-origin refund must be a Zcash t-address (a fresh one of the hop wallet). */
export function reqOut({ dest, amount, recipient, refundT, dry, now, rand, asset }) {
  if (!(asset === "ETH" ? dest.eth : dest.oneClick) || !isAddr(recipient) || !isT(refundT)) throw new Error("bad address");
  return reqOf({ originAsset: ZC.assetId, destAsset: assetOf(dest, asset).assetId, amount, recipient, refundTo: refundT, dry, now, rand });
}
export const outAmount = (orchard, reserve = RESERVE) => (orchard - reserve >= ZC.minIn ? orchard - reserve : 0n);
export const okSize = zatsOut => zatsOut >= ZC.minIn + SHIELD_FEE + RESERVE + 25000n;     // the ZEC we will get must survive the shield fee, the out reserve and still reach the 1Click minimum
export const delayMs = (rand = Math.random) => Math.floor((2 + 8 * rand()) * 60_000);       // 2..10 min
/** Conservative (too early) Zcash height for a unix time: assumes 60 s blocks (real ~75 s) and 500 blocks of slack. */
export const birthdayFromTime = (tSec, tip, nowSec = Date.now() / 1000) => Math.max(ZC.orchardActivation, tip - Math.ceil(Math.max(0, nowSec - tSec) / 60) - 500);
/** Audit 1183 L-1 / L-2: what the user saw at Confirm is kept in the record. feeBps = the Maximum service fee in bps at that moment (null = off), previewZec = the preview's first-leg ZEC (zatoshi, string; absent = unknown).
 *  A re-quote after a reload or an expiry uses these, never the live config. */
export const newState = ({ stealth, chain, dest, recipient, amount, dry, n = 0, mode = DEFAULT_MODE, now = Date.now(), asset, feeBps = (af => af ? af[0].fee : null)(appFeesOf(undefined, "max")), previewZec }) => ({ v: 2, n, stealth: stealth.toLowerCase(), chain: chain.key, dest: dest.key, ...(derivKey(chain.key) ? { deriv: chain.key } : {}), ...(asset === "ETH" ? { asset: "ETH" } : {}), recipient, amount: amount.toString(), feeBps,
  ...(/^[0-9]+$/.test(String(previewZec)) && BigInt(previewZec) > 0n ? { previewZec: String(previewZec) } : {}),
  dry: !!dry, step: "QUOTE_IN", attempt: 0, reserve: RESERVE.toString(), startedAt: now, err: null, mode: MODES[mode] ? mode : DEFAULT_MODE, nAccts: accountsFor(mode), nextAcct: 1 });
export const afterIn = status => (status === "SUCCESS" ? { step: "WAIT_T" } : { step: "FAILED_IN", result: status });
/** Legacy (v1 state, one out-leg). */
export const afterOut = (st, status) => status === "SUCCESS" ? { step: "DONE" }
  : status === "REFUNDED" && st.attempt + 1 < MAX_OUT ? { step: "WAIT_T", attempt: st.attempt + 1, tSeenHeight: null, tSeenAt: null, outQuote: null, outRaw: null, outTx: null }   // ZEC came back to account attempt+1's t-address: shield and send again
  : { step: "FAILED", result: status };
/** The state of one payout part, from its own persisted fields (a record saved by the sequential build reads the same way):
 *  paid = swap SUCCESS; open = ZEC sent, swap not ended (status "AWAITING", or an old record with a tx and no status); refund = swap REFUNDED and not handled yet (tx still set);
 *  failed = any other end; unsent = no ZEC sent yet (also a refunded part whose retry has started: its tx was cleared). */
export const AWAIT = "AWAITING";
export function partState(p) {
  const s = p.status;
  if (s === "SUCCESS") return "paid";
  if (s === AWAIT) return "open";
  if (s === "REFUNDED") return p.tx ? "refund" : "unsent";
  if (s) return "failed";
  return p.tx ? "open" : "unsent";
}
export const openParts = st => (Array.isArray(st.parts) ? st.parts : []).map((p, i) => partState(p) === "open" ? i : -1).filter(i => i >= 0);
const canRetry = p => (p.tries || 0) + 1 < PART_TRIES && p.refundAcct != null;
/** Where the machine goes when it has nothing more to do for the part it just sent (or when a swap has ended while it waits). A failed part stops further sending (as before) and the hop ends FAILED once no swap is open any more.
 *  Otherwise: the next unsent part (its quote waits for the shielded change); only when everything is sent, a refunded part is shielded again and re-sent (so a refund never competes with a send for the wallet); then WAIT_SWAPS; then DONE. */
/** A part that ended for good without paying: FAILED, or REFUNDED with no retry left. -1 = none. */
export const failedPart = st => st.parts.findIndex(p => { const x = partState(p); return x === "failed" || (x === "refund" && !canRetry(p)); });
export function nextStep(st) {
  const P = st.parts, S = P.map(partState), bad = failedPart(st), open = S.includes("open");
  const rf = P.findIndex((p, i) => S[i] === "refund" && canRetry(p));      // 1141 M: a part's own retry is not given up because a different part has ended for good
  if (bad >= 0 && rf < 0) return open ? { step: "WAIT_SWAPS" } : { step: "FAILED", result: P[bad].status };
  const un = bad >= 0 ? -1 : S.indexOf("unsent"); if (un >= 0) return { step: "DELAY", partIdx: un, delayUntil: P[un].at };
  if (rf >= 0) return { step: "WAIT_T", partIdx: rf, attempt: P[rf].refundAcct, tSeenHeight: null, tSeenAt: null };
  return open ? { step: "WAIT_SWAPS" } : { step: "DONE" };
}
const stepNo = st => STEPS.indexOf(st.step === "WAIT_SWAPS" ? "SEND_OUT" : st.step) + 1;      // WAIT_SWAPS is the tail of the last step
export const partsLabel = st => Array.isArray(st.parts) && st.parts.length > 1 ? "payout " + ((st.partIdx || 0) + 1) + " of " + st.parts.length : "";
export const etaText = st => st.mode ? etaLabel(st.mode) : ETA_MIN + " min";
export const progressText = st => DONE_STEPS.has(st.step) ? (st.step === "DONE" ? "Private transfer done" : "Private transfer stopped")
  : "Private transfer: step " + stepNo(st) + "/" + STEPS.length + (partsLabel(st) ? " (" + partsLabel(st) + ")" : "") + " · keep this tab open · ~" + etaText(st);
export function recoveryText(st) {
  if (st.step === "DONE") return "Done.";
  if (st.step === "FAILED_IN") return "The first swap ended as " + st.result + ". The money is back on the stealth address (minus the refund fee).";
  if (st.step === "FAILED") { const n = Array.isArray(st.parts) ? st.parts.filter(p => p.status === "SUCCESS").length : 0;
    return "The last swap ended as " + st.result + (st.outQuote ? " (deposit address " + st.outQuote.depositAddress + ")" : "") + (n ? ". " + n + " of " + st.parts.length + " payouts were already made" : "") + ". Any ZEC left is in the hop wallet, which you can rebuild from this payment's key."; }
  return (st.err ? st.err + ". " : "") + "Nothing is lost: press Resume to continue from step " + stepNo(st) + "/" + STEPS.length + ".";
}
export async function retry(fn, { tries = 4, base = 2000, sleep = sleepMs } = {}) {
  for (let i = 1; ; i++) try { return await fn(); } catch (e) { if (e instanceof Halt || i >= tries) throw e; await sleep(base * 3 ** (i - 1)); }
}

// ---------------------------------------------------------------- split payout (H-1)
export const PART_FLOOR = 150000n, ROUND = 10000n;            // zatoshi: a part is never below this (nor below the 1Click minimum), and never a multiple of ROUND (0.0001 ZEC)
const pickInt = (rand, n) => Math.min(n - 1, Math.floor(rand() * n));
/** total (BigInt zatoshi) -> k random amounts, each >= floor, sum == total, all different, none a round number (k = 1 keeps the total). */
export function splitAmounts(total, k, floor, rand = Math.random) {
  if (!(k >= 1) || total < floor * BigInt(k)) throw new Error("amount too small to split");
  if (k === 1) return [total];
  const w = Array.from({ length: k }, () => 0.5 + rand()), sw = w.reduce((a, b) => a + b, 0), spare = total - floor * BigInt(k);
  const a = w.map(x => floor + BigInt(Math.floor(Number(spare) * x / sw)));
  a[pickInt(rand, k)] += total - a.reduce((x, y) => x + y, 0n);                           // rounding remainder
  const badAt = (x, i) => x % ROUND === 0n || a.some((y, j) => j !== i && y === x), bad = () => a.some(badAt);
  for (let it = 0; bad() && it < 200; it++) {
    const i = a.findIndex(badAt), j = (i + 1 + pickInt(rand, k - 1)) % k, d = BigInt(1 + pickInt(rand, 97));
    if (a[j] - d >= floor) { a[i] += d; a[j] -= d; } else if (a[i] - d >= floor) { a[i] -= d; a[j] += d; }
  }
  if (bad()) throw new Error("could not make the parts irregular");
  return a;
}
/** k ascending send times (ms after the shield finished): the last one is a random total in the mode's range, the others split it by random weights. */
export function planDelays(mode, k, rand = Math.random) {
  const m = modeOf(mode), T = (m.totalMin + rand() * (m.totalMax - m.totalMin)) * MIN, w = Array.from({ length: k }, () => 0.6 + 0.8 * rand()), sw = w.reduce((a, b) => a + b, 0);
  let c = 0; const o = w.map((x, i) => { c += x; return i === k - 1 ? Math.round(T) : Math.round(T * c / sw); });
  if (k > 1 && m.firstMax) o[0] = Math.min(o[0], Math.round(m.firstMax * MIN));      // the first part goes early enough that the last one is not queued behind it
  return o;
}
/** The payout plan from the shielded balance `orchard`: k from the mode, every part pays its own fee reserve; k shrinks if the balance is too small for k parts. */
export function planParts({ orchard, reserve = RESERVE, mode = DEFAULT_MODE, rand = Math.random, now = Date.now(), acct = 0 }) {
  const m = modeOf(mode), floor = PART_FLOOR > ZC.minIn ? PART_FLOOR : ZC.minIn; let k = m.kMin + pickInt(rand, m.kMax - m.kMin + 1);
  let amounts, dist;
  for (;; k--) {                                                                           // k shrinks until the balance can carry k parts of at least `floor` each
    dist = orchard - reserve * BigInt(k);
    if (dist >= floor * BigInt(k)) { try { amounts = splitAmounts(dist, k, floor, rand); break; } catch (e) { if (k === 1) throw e; } }
    if (k === 1) throw new Halt("only " + orchard + " zatoshi are shielded, below the 1Click minimum; they stay in the hop wallet");
  }
  if (k === 1 && amounts[0] % ROUND === 0n && amounts[0] - ROUND >= floor) amounts = [amounts[0] - BigInt(1 + pickInt(rand, 9999))];   // leave a few zatoshi behind: no round amount
  const off = planDelays(mode, k, rand);
  return amounts.map((a, i) => ({ amount: a.toString(), at: now + off[i], acct, tries: 0, reserve: reserve.toString(), quote: null, raw: null, tx: null, expiry: null, refundAcct: null, status: null }));
}

// ---------------------------------------------------------------- quote validation (M-6)
/** 1149 I-1: the delivered amount 1Click reports counts only within the slippage cap of the quote (SLIP_CAP_BPS, the same bound quoteInfoOf holds the quote's own minimum to) on either side: a wrong unit or an odd answer then falls back to the quote on the card and in the total. Display only. */
export const deliveredOk = (got, quote) => { if (!/^[0-9]+$/.test(String(got)) || got === "0" || !quote || !/^[0-9]+$/.test(String(quote.amountOut))) return false; const g = BigInt(got), q = BigInt(quote.amountOut); return (g > q ? g - q : q - g) * 10000n <= q * BigInt(SLIP_CAP_BPS); };
export const MAX_LOSS = 0.03, SLIP_CAP_BPS = 300, QUOTE_MIN_LEFT_MS = 5 * MIN, QUOTE_MAX_LEFT_MS = 2 * 3600_000, TX_EXPIRY_DELTA = 40, QUOTE_TOL = 0.02;   // TX_EXPIRY_DELTA: blocks a Zcash wallet transaction stays valid (ZIP-203 default); QUOTE_TOL: a re-quote of a rebuilt hop may be this much worse than the rate the user approved (2x the 1% slippage every quote already allows) before the user is asked again
/** Checks a 1Click quote against the request and economic sanity; returns the fields we keep. Throws Halt (never retried) with nothing sent. */
export function quoteInfoOf(j, req, { now = Date.now(), minLeft = QUOTE_MIN_LEFT_MS, maxLeft = QUOTE_MAX_LEFT_MS, slipBps = SLIP_CAP_BPS } = {}) {
  const q = j && j.quote; if (!q) throw new Halt("NEAR Intents returned no quote");
  const big = (v, n) => { if (!/^[0-9]+$/.test(String(v))) throw new Halt("the quote's " + n + " is not a number"); return BigInt(v); };
  const aIn = big(q.amountIn, "amountIn"), aOut = big(q.amountOut, "amountOut"), mOut = big(q.minAmountOut == null ? q.amountOut : q.minAmountOut, "minAmountOut");
  if (aIn !== BigInt(req.amount)) throw new Halt("the quote changed the amount; refusing");
  if (aOut <= 0n || mOut <= 0n || mOut > aOut) throw new Halt("the quote's amounts are inconsistent (out " + aOut + ", min " + mOut + ")");
  if (mOut * 10000n < aOut * BigInt(10000 - slipBps)) throw new Halt("the quote allows more than " + slipBps / 100 + "% slippage; refusing");
  const dl = Math.min(...[(j.quoteRequest || {}).deadline, q.deadline].map(Date.parse).filter(Number.isFinite)), left = dl - now;   // the earlier of our request deadline and 1Click's (which can be days away)
  if (!Number.isFinite(dl)) throw new Halt("the quote has no deadline");
  if (left < minLeft) throw new Halt("the quote expires too soon (" + Math.round(left / 1000) + " s)"); if (left > maxLeft) throw new Halt("the quote's deadline is unreasonably far away");
  const dep = q.depositAddress || null;
  if (!req.dry) {
    const fromZec = req.originAsset === ZC.assetId, okAddr = fromZec ? isT(dep) : isAddr(dep);
    if (!okAddr) throw new Halt("the quote has no valid deposit address");
    if (String(dep).toLowerCase() === String(req.refundTo).toLowerCase() || String(dep).toLowerCase() === String(req.recipient).toLowerCase()) throw new Halt("the quote's deposit address equals our own address; refusing");
  }
  return { depositAddress: dep, amountIn: q.amountIn, amountOut: q.amountOut, minOut: mOut.toString(), deadlineMs: dl, ...(req.appFees && req.appFees[0] ? { feeBps: req.appFees[0].fee } : {}) };
}
/** Projected loss (0..1, negative = gain) of the whole transfer: value paid out so far + this quote's rate on the ZEC still to be sent, against the amount that left the stealth address. */
export function projectedLoss({ amountIn, inDec, outDec, paidOut, rate, zatsLeft }) {
  const out = (Number(paidOut) + rate * Number(zatsLeft)) / 10 ** outDec, inn = Number(amountIn) / 10 ** inDec; return 1 - out / inn;
}

/** 1139 I-1: the preview's total cost (what Confirm approves), on the SAME basis as the machine's projectedLoss: value in, `out` paid out (own decimals), nothing paid yet and no rate left to apply. */
export const previewLoss = ({ value, out, inDec, outDec }) => projectedLoss({ amountIn: value, inDec, outDec, paidOut: out, rate: 0, zatsLeft: 0 });

// ---------------------------------------------------------------- chain reads (M-1, M-4) and lightwalletd (M-2); all injectable in ctx
// Public RPCs answer 429 / 502 / 503 / 504 / -32005 / -32011 ("request limit reached", per IP) under load. Only those (-32005 only when its message is not a result-size or range error), and network errors, count as "rate limited / unavailable": retry the same endpoint with backoff
// (3 tries, 400 ms then 1.2 s: long enough for a per-second limit to clear, short enough that a dead endpoint costs ~1.6 s before the next one), then fail over to the next endpoint of chain.rpcs.
// Any other answer (a real revert, bad params, a malformed reply) is final: no retry, no failover. If every endpoint is limited the last error is thrown (fail closed).
export let RPC_RETRY = { tries: 3, base: 400 };
const rpcOnce = async (fetchFn, url, method, params) => {
  const limited = m => Object.assign(new Error("rpc " + method + " failed: " + m), { limited: true });
  let r, j; try { r = await fetchFn(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }); j = await r.json().catch(() => ({})); } catch (e) { throw limited((e && e.message) || "network error"); }
  const code = j && j.error && j.error.code, msg = (j && j.error && j.error.message) || r.status;
  if (r.status === 429 || r.status === 502 || r.status === 503 || r.status === 504 || (code === -32005 && !/more than|results|range/i.test(String(msg))) || code === -32011) throw limited(msg);      // audit 1180 I-2: 502/504 are gateway outages; -32005 "query returned more than N results" is a size error, not a rate limit
  if (!r.ok || j.error || j.result === undefined) throw new Error("rpc " + method + " failed: " + msg); return j.result;
};
const rpcRetry = async (fetchFn, url, method, params) => {      // one endpoint, with backoff; throws the last limited error (e.limited) or the first final one
  let last; for (let i = 1; i <= RPC_RETRY.tries; i++) {
    try { return await rpcOnce(fetchFn, url, method, params); } catch (e) { if (!e.limited) throw e; last = e; if (i < RPC_RETRY.tries) await sleepMs(RPC_RETRY.base * 3 ** (i - 1)); }
  }
  throw last;
};
const rpcCall = async (fetchFn, urls, method, params) => {
  let last; for (const url of [].concat(urls)) { try { return await rpcRetry(fetchFn, url, method, params); } catch (e) { if (!e.limited) throw e; last = e; } }
  throw last;
};
export const readRpc = rpcCall;      // one read with the same retry (3 tries, 400 ms then 1.2 s) and fail-over over chain.rpcs; used by the pay page for its preflight reads
export const setRpcRetry = o => { RPC_RETRY = o; };
const pad32 = h => String(h).replace(/^0x/, "").toLowerCase().padStart(64, "0");
export const AUTH_STATE_SELECTOR = "0xe94a0102";                      // authorizationState(address,bytes32) of EIP-3009
export const AUTH_USED_TOPIC = hex(keccak(enc("AuthorizationUsed(address,bytes32)")));
/** ctx.authUsed(authorizer, nonce) -> bool: has this EIP-3009 nonce been consumed on chain (USDG authorizationState view call)? */
export const makeAuthUsed = (chain, fetchFn = fetch) => async (authorizer, nonce) => {
  const r = await rpcCall(fetchFn, chain.rpcs || chain.rpc, "eth_call", [{ to: chain.token.address, data: AUTH_STATE_SELECTOR + pad32(authorizer) + pad32(nonce) }, "latest"]);
  if (!/^0x[0-9a-fA-F]{1,64}$/.test(r)) throw new Error("unexpected authorizationState answer"); return BigInt(r) !== 0n;
};
/** ctx.countPriorHops(stealth, b0?) -> number of AuthorizationUsed events of this stealth address on the token (every private withdraw spends exactly one). Counts every EIP-3009 use of the address, so it
 *  can only over-count (e.g. after a public withdraw), which skips a counter value but never reuses one. Same answer on every device. */
// RPCs cap eth_getLogs at 10M blocks per call; a stealth address cannot authorize anything before the pay contract existed, so scan from there in windows.
export const LOG_SPAN = 2_000_000, PAY_FROM_BLOCK = { rh: 100_761_230, base: 31_700_000 };   // base: the Announcer era start (our indexer's), so the scan is ~11 windows instead of ~27 from block 0
// fromBlock = the address's earliest announcement block (b0), when known: it cannot authorize anything before its owner learned of it. The 100-block margin covers an indexer block that lags the true one. Unknown -> the old start.
// (A recent b0 makes one short window: an address < ~28 h old on Base, 2 s blocks, stays under publicnode's 50k-block getLogs cap.)
// Audit 1180 M-2 (accepted trust assumption, audit/stealthpay-v3-residuals.md): b0 comes from the indexer, the same component that finds the payments, and only narrows the scan. It is never the whole answer:
// startHop takes max(IndexedDB counter + 1, this count), so the local hop records of this device always count too. Residual: an indexer gap, or a key used on another device before this indexer saw the address.
// Audit 1180 M-3: ONE endpoint answers the whole count (head, every getLogs window, transaction count). If it is limited/unavailable, or its head later turns out lower than the tip it reported first, the count restarts
// from scratch on the next endpoint; answers of two endpoints are never mixed. If every endpoint fails the last error is thrown.
// Audit 1181 L-3: the highest tip any endpoint has reported is carried across failovers, and an endpoint whose tip is lower (or below b0, a block the indexer has already seen) is lagging: its answer is dropped and the next
// endpoint is asked. The transaction count is read AT the tip block the logs were read to, so one count is one snapshot. If that form errors the count FAILS (no fallback to "latest"): "latest" is exactly the
// unpinned read a lagging backend behind the URL could answer with an older state, and a count that cannot be made is safer than one that may be low.
// Audit 1181 I-2: the number of getLogs windows is capped. A bogus tip such as 2^53 would otherwise mean billions of requests.
// Audit 1182 I-4: MAX_WINDOWS = 2000 windows of LOG_SPAN is 4 billion blocks: 13 years of rh (104 ms blocks) from its first block, so no honest tip reaches it, and a bogus tip such as 0x1fffffffffffff is still refused (200 was only about 1.3 years at rh's rate).
export const MAX_WINDOWS = 2000;
// Audit 1182 L-3: the same-origin indexer's chain_head (best effort, short timeout; null = unknown, then only the checks below apply) is a head the RPC endpoints do not control.
export const INDEXER_HEAD_MS = 3000;      // the count must not wait on a slow indexer: it is only a cross-check
export const indexerHeadOf = async (chain, fetchFn = fetch) => {
  try { const r = await fetchFn(chain.api + "/head", { cache: "no-store", signal: timeoutSignal(INDEXER_HEAD_MS) }), d = await r.json(), h = d && d.chain_head; return r.ok && Number.isSafeInteger(h) && h > 0 ? h : null; } catch { return null; }
};
const LAG_MS = 60000;      // an endpoint more than a minute of blocks (chain.block_ms) behind the indexer's head is limited (next endpoint)
export const makeCountPriorHops = (chain, fetchFn = fetch, indexerHead = indexerHeadOf) => async (stealth, fromBlock) => {
  let maxTip = 0;
  const ihp = Promise.resolve().then(() => indexerHead(chain)).catch(() => null);      // audit 1183 I-4: the indexer-head fetch runs while the first RPC read does; it is awaited before the floor is used
  const countOn = async url => {
    const hex = await rpcRetry(fetchFn, url, "eth_blockNumber", []);
    const ih = await ihp, floor = Number.isSafeInteger(ih) && ih > 0 && chain.block_ms > 0 ? ih - Math.ceil(LAG_MS / chain.block_ms) : 0; if (typeof hex !== "string" || !/^0x[0-9a-fA-F]+$/.test(hex)) throw new Error("unexpected block number");      // 1180 L-1: null / "" / non-hex is an error, never tip 0
    const tip = Number(BigInt(hex)); if (!Number.isSafeInteger(tip)) throw new Error("unexpected block number");
    const known = Number.isInteger(fromBlock) && fromBlock >= 0, start = Math.min(tip, known ? Math.max(0, fromBlock - 100) : PAY_FROM_BLOCK[chain.key] || 0);
    if ((tip - start) / LOG_SPAN > MAX_WINDOWS) throw Object.assign(new Error("implausible block number " + tip), { limited: true });      // not remembered in maxTip: a bogus tip must not make the honest endpoints look lagging
    if (known && tip < fromBlock) throw Object.assign(new Error("rpc is behind the address's first block"), { limited: true });
    if (tip < maxTip) throw Object.assign(new Error("rpc is behind another endpoint"), { limited: true });
    if (tip < floor) throw Object.assign(new Error("rpc is behind the indexer's head"), { limited: true });
    let n = 0;
    for (let a = start; a <= tip; a += LOG_SPAN) {
      const r = await rpcRetry(fetchFn, url, "eth_getLogs", [{ address: chain.token.address, fromBlock: "0x" + a.toString(16), toBlock: "0x" + Math.min(tip, a + LOG_SPAN - 1).toString(16), topics: [AUTH_USED_TOPIC, "0x" + pad32(stealth)] }]);
      if (!Array.isArray(r)) throw new Error("unexpected logs answer"); n += r.length;
    }
    if (chain.eth) {      // an ETH hop spends the address with a plain transaction, no AuthorizationUsed: the address's own transaction count joins the count, so a hop of either kind never reuses the counter (hop wallet) of the other. It can only over-count too.
      // audit 1182 I-1: a backend that does not have the state at the just-read tip (a load balancer behind one URL) is a lagging endpoint: the next one is asked. NEVER "latest".
      const c = await rpcRetry(fetchFn, url, "eth_getTransactionCount", [stealth, "0x" + tip.toString(16)]).catch(e => { throw !e.limited && /header not found|missing trie node|block not found|unknown block/i.test(e.message) ? Object.assign(e, { limited: true }) : e; }); if (typeof c !== "string" || !/^0x[0-9a-fA-F]{1,16}$/.test(c)) throw new Error("unexpected transaction count"); n += Number(BigInt(c));
    }
    maxTip = Math.max(maxTip, tip);      // audit 1183 I-5: committed only once this endpoint has COMPLETED its count (logs and state read at its tip), so an endpoint that reports a tip but cannot answer at it does not make the next one look lagging
    const hex2 = await rpcRetry(fetchFn, url, "eth_blockNumber", []);      // the same endpoint's head must not have gone backwards (a load balancer behind one URL, a node resyncing): then the answers above are not trustworthy
    if (typeof hex2 !== "string" || !/^0x[0-9a-fA-F]+$/.test(hex2)) throw new Error("unexpected block number");
    if (BigInt(hex2) < BigInt(hex)) throw Object.assign(new Error("rpc head went backwards"), { limited: true });
    return n;
  };
  let last; for (const url of [].concat(chain.rpcs || chain.rpc)) { try { return await countOn(url); } catch (e) { if (!e.limited) throw e; last = e; } }
  throw last;
};
/** ctx.txKnown(txid) -> true / false (lightwalletd GetTransaction through the gRPC-web proxy, like zec-return.js); throws when it cannot tell. */
/** UTXOs of a t-address straight from lightwalletd (one cheap call, no wallet sync): [{ value, height }]. Times out after 20 s so a hung proxy cannot freeze the wait loop. */
export const makeGetUtxos = (fetchFn = fetch, base = ZC.lightwalletd) => async addr => withTimeout((async () => (await import("./zec-return.js")).getUtxos(base, addr, fetchFn))(), 20000, "lightwalletd UTXO query");
const oneLineErr = e => String((e && e.message) || e).split("\n")[0].slice(0, 120);
export const withTimeout = (p, ms, what) => { let t; return Promise.race([p, new Promise((_, rej) => { t = setTimeout(() => rej(Object.assign(new Error(what + " timed out after " + Math.round(ms / 1000) + " s"), { timedOut: true })), ms); })]).finally(() => clearTimeout(t)); };      // 1111 I-2: typed, so callers do not classify by message text
const isTimeout = e => !!(e && e.timedOut);
export const makeTxKnown = (fetchFn = fetch, base = ZC.lightwalletd) => async txid => (await import("./zec-return.js")).txKnown(base, txid, fetchFn);

// ---------------------------------------------------------------- storage: key = "<stealth>#<n>", value = { st, db } (db = wallet bytes)
export function idbStore(name = "stealth-zec-hop") {
  // 1088 L-4: every way a request can end settles the promise (abort, blocked, version change); a failed open is not cached; storage is asked to be persistent (no silent eviction)
  let dbp; const open = () => dbp ||= new Promise((res, rej) => { const r = indexedDB.open(name, 1); r.onupgradeneeded = () => r.result.createObjectStore("hops"); r.onsuccess = () => { r.result.onversionchange = () => { r.result.close(); dbp = null; }; res(r.result); }; r.onerror = () => rej(r.error); r.onblocked = () => rej(new Error("storage is blocked by another tab")); try { navigator.storage && navigator.storage.persist && navigator.storage.persist(); } catch {} }).catch(e => { dbp = null; throw e; });
  const run = (mode, f) => open().then(db => new Promise((res, rej) => { const t = db.transaction("hops", mode), q = f(t.objectStore("hops")); t.oncomplete = () => res(q.result); t.onerror = () => rej(t.error); t.onabort = () => rej(t.error || new Error("storage write aborted")); }));
  return { get: k => run("readonly", s => s.get(k)), put: (k, v) => run("readwrite", s => s.put(v, k)), add: (k, v) => open().then(db => new Promise((res, rej) => { const t = db.transaction("hops", "readwrite"), q = t.objectStore("hops").add(v, k); q.onerror = ev => { ev.preventDefault(); rej(q.error && q.error.name === "ConstraintError" ? Object.assign(new Error("record exists"), { code: "EXISTS" }) : q.error); }; t.oncomplete = () => res(); t.onabort = () => rej(t.error || new Error("storage write aborted")); })), keys: () => run("readonly", s => s.getAllKeys()) };
}
export const memStore = () => { const m = new Map(); return { get: async k => m.get(k) && structuredClone(m.get(k)), put: async (k, v) => void m.set(k, structuredClone(v)), add: async (k, v) => { if (m.has(k)) throw Object.assign(new Error("record exists"), { code: "EXISTS" }); m.set(k, structuredClone(v)); }, keys: async () => [...m.keys()] }; };
/** Latest hop record of a stealth address on `chainKey`, or null. rh / no chain: the "<stealth>#<n>" keys, exactly as before, except a record that names another chain (audit 1182 L-1: st.chain not "rh", a
 *  Base-labelled legacy record) is ignored, so it can never block the rh page. Another chain: ONLY its own "<chain>:<stealth>#<n>" keys (1182 L-1: no legacy-key record is read on a non-rh chain). Highest n wins. */
export async function findHop(store, stealth, chainKey) {
  const d = derivKey(chainKey), lp = stealth.toLowerCase() + "#", all = await store.keys(), nOf = (k, p) => Number(k.slice(p.length));
  if (!d) {
    const cands = all.filter(k => k.startsWith(lp)).map(k => ({ k, n: nOf(k, lp) })).sort((a, b) => b.n - a.n);
    for (const c of cands) { const rec = await store.get(c.k); if (rec && rec.st && !(rec.st.chain && rec.st.chain !== LEGACY_DERIV)) return { key: c.k, rec }; }      // highest n first; a record without st.chain is an old rh one and still counts; one without st (1183 I-6) is skipped
    return null;
  }
  const cands = all.filter(k => k.startsWith(d + ":" + lp)).map(k => ({ k, n: nOf(k, d + ":" + lp) })).sort((a, b) => b.n - a.n);
  for (const c of cands) { const rec = await store.get(c.k); if (rec && rec.st) return { key: c.k, rec }; }      // 1183 I-6: a record without st is skipped on every chain
  return null;
}
/** Is there spendable ZEC on the transparent addresses of hop wallet n (the same scanAccts x SCAN_INDEXES addresses the Return flow sweeps)? Anything unreadable counts as "yes" through the thrown error. */
async function hopHoldsZec(ctx, n, rec = null) {
  const ZR = await import("./zec-return.js"), seed = await withTimeout(mnemonicSeed(await mnemonicFor(ctx.priv, ctx.words, n, derivOf(rec && rec.st))), 30000, "Seed derivation");      // 1122 I-2; 1181 M-1: the derivation the record started with
  for (let a = 0; a < scanAccts(rec && rec.st); a++) for (let i = 0; i < SCAN_INDEXES; i++) { const raw = await ctx.getUtxos(ZR.deriveT(seed, ZR.tPath(a, i)).addr); if (ZR.sweepSet(raw).length || raw.truncated) return true; }
  // 1122 L-3: shielded ZEC counts too (the hop wallet is restored from its saved bytes and synced; any failure throws = "could not check", so nothing is started)
  if (rec && rec.db && (ctx.Zjs || ctx.loadZjs)) {      // no saved wallet = none was ever set up, so nothing could have been shielded
    const left = await hopSummary(ctx, rec); if (holdsZec(left)) return true; }
  return false;
}
export async function startHop(ctx) {
  const ck = ctx.chain && ctx.chain.key, old = await findHop(ctx.store, ctx.stealth, ck);
  if (old && !["DONE", "FAILED_IN"].includes(old.rec.st.step) && old.rec.st.hidden !== true) throw new Error("an earlier private transfer from this address is unfinished: resume it first");
  if (old && old.rec.st.hidden === true && !["DONE", "FAILED_IN"].includes(old.rec.st.step) && ctx.getUtxos) {      // 1111 L-4: a hidden record must not orphan ZEC that arrived (or stayed) on its hop wallet
    let holds; try { holds = await hopHoldsZec(ctx, old.rec.st.n || 0, old.rec); } catch (e) { throw new Error("could not check whether the earlier transfer from this address still holds ZEC (" + e.message + "); nothing was started"); }
    if (holds) { await ctx.store.put(old.key, { ...old.rec, st: { ...old.rec.st, hidden: false, step: "FAILED", earlierFunds: true } });
      throw Object.assign(new Error("Finish or return the earlier transfer first: it still holds ZEC. Press Return money on its card."), { code: "EARLIER_HOP" }); }
  }
  let local = old ? old.rec.st.n + 1 : 0;                                   // the IndexedDB counter is only a cache (M-4): the chain's count wins when it is higher; if it cannot be read we do not start
  let chainN = 0; if (ctx.countPriorHops) { try { chainN = await ctx.countPriorHops(ctx.stealth, ctx.b0); } catch (e) { throw new Error("could not read this address's earlier hops from the chain (" + e.message + "); nothing was started"); }
    if (!Number.isInteger(chainN) || chainN < 0) throw new Error("bad hop count from the chain"); }
  local = Math.max(local, ...(await localNsAll(ctx.store, ctx.stealth, ck)).map(x => x + 1));      // 1181 M-1: every local record of this stealth counts (legacy keys too, on every chain since 1183 L-3, so a foreign-labelled record is never overwritten): a higher n is only a different wallet index, never a lower count
  let n = Math.max(local, chainN), st;
  for (let tries = 0; ; tries++) {      // 1183 L-3: store.add, never put: a key taken meanwhile (another tab, a record this scan could not see) moves the hop to n + 1. The bound only stops a store that answers EXISTS forever.
    st = newState({ ...ctx, n });
    if (Number.isFinite(ctx.approvedLoss) && ctx.approvedLoss >= 0 && ctx.approvedLoss < 1) st.approvedLoss = ctx.approvedLoss;      // 1138 L-3: the preview's total cost the user accepted by pressing Confirm
    try { await (typeof ctx.store.add === "function" ? ctx.store.add : ctx.store.put)(recKey(ctx.stealth, n, st.deriv), { st, db: null }); break; }
    catch (e) { if (e && e.code === "EXISTS" && tries < 100) { n++; continue; } throw e; }
  }
  return runHop(ctx);
}
const WEBZJS_SHA256 = { "snippets/wasm-bindgen-rayon-38edf6e439f6d70d/src/workerHelpers.js": "ced20c0060b44d75ea4b16adc149130cf29aea92362b526812133d94ec5b9d42",
  "snippets/wasm_thread-8ee53d0673203880/src/wasm32/js/module_worker_start.js": "ab01d522953252ac38bfebedf17a2049db7aca39804b860e11ecc8b67156235b",
  "snippets/wasm_thread-8ee53d0673203880/src/wasm32/js/module_workers_polyfill.min.js": "8a1b206907df127c5477d4ae4d78799a5bae18ca31b6b386fe835a0bb7fe55e7",
  "snippets/wasm_thread-8ee53d0673203880/src/wasm32/js/web_worker_module.bundler.js": "4bac092d7b282bd22e9f485be7a45b6b0409179b50b705694efcb9f296718fbd",
  "webzjs_wallet.js": "728a97807b04ce52c3e8f1cd0c77de9a0072935d9c97d90831d0171d0ac91195",
  "webzjs_wallet_bg.wasm": "8b218ea3d3058f24c4e2b0b5097cf588c5a08eafc1b0722e5a6b11474d7fdcd4" };   // keep in step with web/vendor/webzjs/SHA256SUMS
/** 1104 M-1: the bytes that are hashed are the bytes that run. The glue and the snippets it imports are fetched once, hashed, and executed from Blob URLs of exactly those bytes (the glue's three static
 *  imports are pointed at blobs of the verified snippet bytes). Worker threads started by the wasm still load the vendor files by URL (workerHelpers.js, web_worker_module.bundler.js and the glue they import):
 *  those are the same-origin files whose hashes were just checked, but their second fetch is not pinned. `base` must be an absolute URL. `fetchFn` / `doImport` are injectable for tests. */
export async function loadZjs(base = new URL("./vendor/webzjs/", import.meta.url), { fetchFn = fetch, doImport = u => import(u), hashes = WEBZJS_SHA256 } = {}) {
  if (!self.crossOriginIsolated) throw new Error("this page is not cross-origin isolated (COOP/COEP), so the Zcash wallet cannot run here");
  // The wasm below receives the seed phrase: refuse to run any bytes other than the audited build (hashes = web/vendor/webzjs/SHA256SUMS; ops/build_webzjs.sh refreshes them).
  const hexOf = async b => [...new Uint8Array(await crypto.subtle.digest("SHA-256", b))].map(x => x.toString(16).padStart(2, "0")).join("");
  const get = async f => { const r = await fetchFn(new URL(f, base), { cache: "no-store", credentials: "omit" }); if (!r.ok) throw new Error("cannot load " + f); return r.arrayBuffer(); };
  const names = Object.keys(hashes), bytes = await Promise.all(names.map(get)), by = {};
  for (let k = 0; k < names.length; k++) { if (await hexOf(bytes[k]) !== hashes[names[k]]) throw new Error("the Zcash wallet files do not match the audited build (" + names[k] + "); refusing to load them"); by[names[k]] = bytes[k]; }
  const dec = new TextDecoder("utf-8", { fatal: true }), urls = [], blob = text => { const u = URL.createObjectURL(new Blob([text], { type: "text/javascript" })); urls.push(u); return u; };
  const abs = f => new URL(f, base).href;
  try {
    const SN = "snippets/wasm-bindgen-rayon-38edf6e439f6d70d/src/workerHelpers.js", MS = "snippets/wasm_thread-8ee53d0673203880/src/wasm32/js/module_worker_start.js", PF = "snippets/wasm_thread-8ee53d0673203880/src/wasm32/js/module_workers_polyfill.min.js";
    const swap = (text, from, to, what) => { if (!text.includes(from)) throw new Error("unexpected shape of " + what + "; refusing to load it"); return text.split(from).join(to); };
    // worker-spawning URLs inside the snippets would resolve against a blob: point them at the real (hash-checked) vendor files
    const helpers = swap(dec.decode(by[SN]), "new URL('./workerHelpers.js', import.meta.url)", JSON.stringify(abs(SN)), "workerHelpers.js");
    const helpers2 = swap(helpers, "import('../../../webzjs_wallet.js')", "import(" + JSON.stringify(abs("webzjs_wallet.js")) + ")", "workerHelpers.js (wallet import)");      // 1123 I-4: a replace that matches nothing is an error, not a silent no-op
    const start = swap(dec.decode(by[MS]), "new URL('./web_worker_module.bundler.js', import.meta.url)", JSON.stringify(abs("snippets/wasm_thread-8ee53d0673203880/src/wasm32/js/web_worker_module.bundler.js")), "module_worker_start.js");
    let glue = dec.decode(by["webzjs_wallet.js"]);
    glue = swap(glue, "from './" + SN + "'", "from " + JSON.stringify(blob(helpers2)), "the glue (rayon import)");
    glue = swap(glue, "from './" + MS + "'", "from " + JSON.stringify(blob(start)), "the glue (thread start import)");
    glue = swap(glue, "from './" + PF + "'", "from " + JSON.stringify(blob(dec.decode(by[PF]))), "the glue (polyfill import)");
    glue = glue.split("import.meta.url").join(JSON.stringify(abs("webzjs_wallet.js")));
    const m = await doImport(blob(glue)); await m.default({ module_or_path: by["webzjs_wallet_bg.wasm"] }); await m.initThreadPool(Math.min(4, navigator.hardwareConcurrency || 2)); return m;
  } finally { setTimeout(() => urls.forEach(u => URL.revokeObjectURL(u)), 60_000); }
}
let zjsP; export const sharedZjs = () => zjsP ||= loadZjs().catch(e => { zjsP = null; throw e; });

// ---------------------------------------------------------------- the machine
/** ctx: { store, stealth, priv, chain, dest, recipient, amount, dry, mode("max"; old "fast"/"private" only to resume), stopAt, api, words, loadZjs, fetchFn, fetchFnOut, sleep, rand, base, maxLoss,
 *          waitReceipt(hash)->{ok}, balance()->BigInt, randomNonce(), authUsed(authorizer,nonce)->bool, txKnown(txid)->bool, countPriorHops(stealth)->n, onProgress(st,msg) }
 *  Returns the state. st.err set = halted (resume = call runHop again); DONE_STEPS = finished. */
export async function runHop(ctx) {
  const { store, sleep: rawSleep = sleepMs, base = PW.ONECLICK } = ctx, found = await findHop(store, ctx.stealth, ctx.chain && ctx.chain.key), runAt = Date.now();
  if (!found) throw new Error("no private transfer to resume"); const { key, rec } = found, st = rec.st;
  const rawFetch = ctx.fetchFn || fetch, iso = f => (u, init = {}) => f(u, { ...init, credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store" });   // M-5: no cookies / referrer to 1Click
  const fIn = iso(rawFetch), fOut = iso(ctx.fetchFnOut || rawFetch), fetchFn = rawFetch;                  // fOut may be a different network path (proxy) than fIn
  const mn = await mnemonicFor(ctx.priv, ctx.words, st.n || 0, derivOf(st)), say = m => ctx.onProgress && ctx.onProgress(st, m), save = () => store.put(key, rec);
  const go = async (step, patch = {}) => { Object.assign(st, patch, { step }, st.step === step && st.stepAt ? {} : { stepAt: Date.now() }); await save(); };
  if (!st.stepAt) st.stepAt = Date.now();                        // state saved by older code: count from now
  const partsOn = () => Array.isArray(st.parts);
  const legacy = { get quote() { return st.outQuote; }, set quote(v) { st.outQuote = v; }, get raw() { return st.outRaw; }, set raw(v) { st.outRaw = v; }, get tx() { return st.outTx; }, set tx(v) { st.outTx = v; },
    get expiry() { return st.outExpiry; }, set expiry(v) { st.outExpiry = v; }, get acct() { return st.attempt; }, set acct(_) {}, get amount() { return null; }, get reserve() { return st.reserve; }, set reserve(v) { st.reserve = v; }, get tries() { return st.attempt; }, set tries(_) {} };
  const P = () => partsOn() ? st.parts[st.partIdx || 0] : legacy;     // the payout part in work; an old (v1) state has one out-leg kept in the old fields
  let W = null, Z = null;
  // 1105 L-3: every call into WebZjs / lightwalletd is bounded. A hang becomes a retryable error with a one-line cause; the wallet object is dropped so the retry restores a fresh one from the saved bytes.
  const wc = (fn, ms, what) => withTimeout(Promise.resolve().then(fn), ctx.walletTimeoutMs ?? ms, what).catch(e => { if (isTimeout(e)) W = null; throw e; });
  const wallet = async () => {                                   // restore from the saved bytes, or create the accounts at the stored birthday (re-creating gives the same addresses)
    if (W) return W; Z = ctx.Zjs || (ctx.Zjs = await ctx.loadZjs());
    const nw = W = new Z.WebWallet(ZC.network, ZC.lightwalletd, 1, 1, rec.db || null);        // 1111 L-1: setup works on its own object; a timeout that drops W mid-way makes this attempt fail and the outer retry build a fresh one
    try {                                                       // 1122 L-1: ANY failed setup (not only a timeout) drops the half-built wallet, so the retry builds a complete one
    if (!rec.db) {
      if (st.birthday == null) { st.birthday = Number(await retry(() => wc(() => nw.get_latest_block(), 20000, "Zcash tip query"))) - 10; await save(); }
      st.accts = []; for (let i = 0; i < (st.nAccts || MAX_OUT + 1); i++) st.accts.push(await wc(() => nw.create_account("hop" + i, mn, i, st.birthday), 60000, "Zcash account setup"));
      rec.db = await wc(() => nw.db_to_bytes(), 60000, "Zcash wallet save"); await save();
    }
    if (W !== nw) throw new Error("the Zcash wallet was reset while it was being set up; retrying");
    } catch (e) { if (W === nw) W = null; throw e; }
    return nw;
  };
  const saveWallet = async () => { const w = await wallet(); rec.db = await wc(() => w.db_to_bytes(), 60000, "Zcash wallet save"); await save(); };
  // Sync with a live status line. MEASURED 30.10 (see SYNC_MIN): the first sync() of a new wallet takes 5-6 s, every later one 1-3 s (1 or 5 accounts, also after a restore from saved bytes); the old 145-340 s was the wasm before the
  // subtree-root skip (938d5b6). WebZjs has no progress callback and blocks get_wallet_summary while syncing, so the percent is an estimate. A sync is still not free on a slow link, so waits prefer the lightwalletd UTXO query.
  const beatMs = ctx.beatMs || 5000, syncMax = ctx.syncMaxMs || 15 * 60_000;
  const syncW = async () => {
    let w = await wallet(), blocks = null;
    try { const s0 = await wc(() => w.get_wallet_summary(), 15000, "wallet summary"); if (s0 && s0.chain_tip_height > 0 && s0.fully_scanned_height > 0) blocks = s0.chain_tip_height - s0.fully_scanned_height; if (blocks <= 0) blocks = null; }
    catch (e) { if (isTimeout(e)) w = await wallet(); }       // 1111 M-1: the timeout dropped W; the sync below runs on the freshly restored wallet, the one the balance read will use (the estimate just stays rough)
    const again = !!st.syncedOnce, t0 = Date.now(), n = (st.accts || []).length || 1;
    const est = again ? 2000 + 200 * n : 4000 + (blocks == null ? 100 : blocks) * 120;      // measured: repeat 0.8-2.8 s for 1-5 accounts; first sync 5.3-6.4 s for 21 blocks (estimate 6.5 s)
    const line = () => { const e = Date.now() - t0; return "Syncing Zcash wallet " + Math.min(95, Math.floor(100 * e / est)) + "%" + (again ? " (a repeat refresh takes ~" + Math.round(est / 1000) + " s)" : blocks != null ? " (" + blocks + " blocks)" : "") + " · " + Math.round(e / 1000) + " s"; };
    say(line()); const iv = setInterval(() => say(line()), beatMs);
    try { await withTimeout(w.sync(), syncMax, "Zcash wallet sync"); st.syncedOnce = true; } catch (e) { if (isTimeout(e)) { W = null; say("Problem: " + e.message + " · retrying"); } throw e; } finally { clearInterval(iv); }   // W = null: the next call restores a fresh wallet from the last saved bytes
  };
  const bal = async i => {                                       // sync, then the balances of account i
    await retry(() => syncW()); const w = await wallet();
    const e = ((await wc(() => w.get_wallet_summary(), 30000, "wallet summary")).account_balances.find(x => x[0] === st.accts[i]) || [0, {}])[1];
    return { t: BigInt(e.unshielded_balance || 0), o: BigInt(e.orchard_balance || 0) + BigInt(e.ironwood_balance || 0), p: BigInt(e.pending_change || 0) + BigInt(e.pending_spendable || 0) };
  };
  const taddr = async i => { const w = await wallet(); return wc(() => w.get_current_address_transparent(st.accts[i]), 20000, "Zcash address query"); };
  const tip = async () => Number(await retry(() => wc(async () => (await wallet()).get_latest_block(), 20000, "Zcash tip query")));      // 1111 L-1: the wallet is fetched INSIDE the retried call, so a retry after a timeout restores a fresh one
  const utxoOf = async a => { if (!ctx.getUtxos) return undefined; try { const u = (await ctx.getUtxos(a)).filter(x => x.height > 0); return { sum: u.reduce((s, x) => s + BigInt(x.value), 0n), height: u.reduce((m, x) => Math.max(m, x.height), 0) }; } catch { return undefined; } };   // undefined = cannot tell
  const allocAcct = async () => { const a = st.nextAcct || MAX_OUT + 1; if (a >= st.accts.length) throw new Halt("no fresh hop account left for a refund address; nothing was sent"); st.nextAcct = a + 1; await save(); return a; };
  const until = async (what, ms, fn, every = 10000) => { const t0 = Date.now(); for (;;) { if (await fn()) return; if (Date.now() - t0 > ms) throw new Halt(what + " is taking too long"); say("Waiting for " + what + "… " + Math.round((Date.now() - t0) / 1000) + " s"); await sleep(every); } };
  // ONE look at 1Click's status of a deposit address. null = the answer could not be read (network, rate limit, 5xx, no status in the body).
  const look = async (a, f) => { const r = await f(base + "/v0/status?depositAddress=" + encodeURIComponent(a), { cache: "no-store", signal: timeoutSignal(30000) }).catch(() => null); const j = r && r.ok ? await r.json().catch(() => null) : null; return j && typeof j.status === "string" && j.status ? j.status : null; };
  const status = async (a, f) => (await look(a, f)) || PENDING;      // USDG / USDC: an unreadable answer reads as "nothing seen yet", as it always did
  // 1149 M-1: the ETH paths never read an unreadable answer as "nothing seen" (that would let a second deposit be signed during an outage): they hold. true = 1Click has seen the deposit address.
  const seenBy1Click = async a => { const s = await look(a, fIn); if (s === null) throw new Halt("could not read NEAR Intents' answer about the deposit address " + a + "; nothing new was signed. Press Continue to check again"); return s !== PENDING; };
  const poll = async (a, label, ms, f) => { try { return await PW.pollStatus({ base, depositAddress: a, fetchFn: f, sleep, intervalMs: 4000, timeoutMs: ms, onUpdate: s => say(label + ": " + s.status) }); } catch (e) { throw new Halt(e.message); } };
  // ---- payout swaps are followed apart from the sending (31.10). swapTick only asks 1Click (never the wallet), never throws, and only ever changes the status of a part whose ZEC is already sent, so it cannot clash with
  // the part the machine is working on. It runs between steps (main loop), inside every wait (the `sleep` handlers use) and in WAIT_SWAPS. There is no timer or background task: when the run ends nothing is left running.
  const SWAP_TICK_MS = ctx.swapTickMs ?? 15000, swapErrs = new Map(), swapSeen = new Map(); let tickAt = 0;
  const partTag = i => "Payout " + (i + 1) + " of " + st.parts.length;
  const swapTick = async (force = false, announce = false) => {
    if (!Array.isArray(st.parts) || st.dry) return;
    const now = Date.now(); if (!force && now - tickAt < SWAP_TICK_MS) return; tickAt = now;
    let changed = false;
    for (const i of openParts(st)) {
      const p = st.parts[i]; if (!p.quote || !p.quote.depositAddress) continue;
      let j = null;
      try { const r = await fOut(base + "/v0/status?depositAddress=" + encodeURIComponent(p.quote.depositAddress), { cache: "no-store", signal: timeoutSignal(30000) }); j = r && r.ok ? await r.json().catch(() => null) : null; } catch { j = null; }
      if (!j || typeof j.status !== "string") { swapErrs.set(i, (swapErrs.get(i) || 0) + 1); continue; }      // a failed look is "no news", the swap is looked at again; nothing aborts
      swapErrs.set(i, 0);
      if (announce && swapSeen.get(i) !== j.status) { swapSeen.set(i, j.status); say(partTag(i) + ": swap " + j.status); }
      if (PW.TERMINAL.has(j.status)) {
        const t = (((j.swapDetails || {}).destinationChainTxHashes) || [])[0];
        p.status = j.status; p.endAt = Date.now(); const got = String((j.swapDetails || {}).amountOut ?? ""); if (deliveredOk(got, p.quote)) p.outActual = got;      // live run 01.11: the delivered amount differed from the quote by 0.012 USDG; the card states what arrived
        if (t && t.hash) p.payoutTx = { hash: String(t.hash), url: String(t.explorerUrl || "") }; changed = true;
      }
    }
    if (changed) { try { await save(); } catch {} }
  };
  const sleep = async ms => { await rawSleep(ms); await swapTick(); };
  const txidOf = raw => hex(unhex(raw).slice(0, 32).reverse()).slice(2);
  const known = async raw => { try { return ctx.txKnown ? await ctx.txKnown(txidOf(raw)) : undefined; } catch { return undefined; } };      // true / false / undefined = cannot tell
  const relay = async () => {
    if (st.dry) throw new Error("dry run never calls the relayer");
    const { r, d } = await postRelay(fetchFn, ctx.api + "/relay", st.auth, { sleep: ctx.sleep, onBusy: m => ctx.onProgress && ctx.onProgress(m), check: ctx.authUsed ? () => ctx.authUsed(st.auth.from, st.auth.nonce) : null, validUntil: st.auth.validBefore });   // 1098 L-3: a 502/504 is settled on chain before any retry
    if (d.used) return null;                                     // the relayer did get it: the authorization is used on chain (postRelay read that from the chain)
    if (r.ok && d.hash) { if (!/^0x[0-9a-fA-F]{64}$/.test(String(d.hash))) throw new Error("the relayer answered with a malformed transaction hash; nothing was recorded"); return d.hash; }   // 1105 M-1: never save an unchecked string as the deposit hash
    if (/already used/.test(d.error || "")) {                    // 1105 M-1: the API's words alone prove nothing; the chain must say this nonce is used
      let used; try { used = ctx.authUsed ? await ctx.authUsed(st.auth.from, st.auth.nonce) : undefined; } catch { used = undefined; }
      if (used === true) return null;
      throw new Halt("the relayer says this authorization was already used, but the chain does not confirm it; nothing new was signed. Press Continue to check again");
    }
    throw new Error(d.error || "relayer error");
  };
  const fmtMS = ms => { const x = Math.max(0, Math.floor(ms / 1000)); return Math.floor(x / 60) + ":" + String(x % 60).padStart(2, "0"); };
  /** The step after a payout part was sent or a swap ended (see nextStep). A refunded part restarts its retry here (own refund account, fresh quote); DONE records the totals; FAILED names the result. */
  const advance = async () => {
    const a = nextStep(st);
    if (a.step === "WAIT_T") { const q = st.parts[a.partIdx]; q.tries = (q.tries || 0) + 1; q.quote = null; q.raw = null; q.tx = null; q.expiry = null; q.sentAt = null; }
    if (a.step === "DONE") {
      const ok = st.parts.filter(x => x.status === "SUCCESS");
      a.doneAt = Date.now(); a.payoutTxs = ok.map(x => x.payoutTx).filter(Boolean); if (a.payoutTxs[0]) a.payoutTx = a.payoutTxs[0];
      a.outTotal = ok.reduce((s, x) => s + BigInt(x.outActual || x.quote.amountOut), 0n).toString();
    }
    return go(a.step, a);
  };
  /** DEPOSIT_IN for native ETH: no authorization and no relayer, the stealth key signs a plain transaction to the quote's deposit address. ctx.eth = { prepare({to,value}) -> signed tx, send(tx), status(tx), balance()? } (web/eth-send.js).
   *  The signed bytes are saved (st.ethTx) BEFORE the first broadcast. They are the only thing sent for this deposit while their nonce is free: a resume asks the chain what became of them and re-sends the SAME bytes. They are dropped (1144 M-2) only when the chain
   *  shows their nonce is still FREE and they cannot be used any more (the quote is about to expire, or the node refused them), or when that nonce was taken by another transaction / the bytes reverted. A dropped transaction goes to st.prevIn with its quote:
   *  the replacement must use the SAME nonce (checked below), so at most one of the two can ever be mined, and a later pass still looks at the old deposit address (1144 L-2). -> true when it moved the hop to another step (the caller returns), false when the deposit is done */
  const prevOf = () => Array.isArray(st.prevIn) ? st.prevIn : [];
  const dropEth = async why => {      // the saved bytes are given up, their quote and bytes are kept in st.prevIn; the hop starts over with a new quote
    say(why); await go("QUOTE_IN", { prevIn: [...prevOf(), { quote: st.inQuote, tx: st.ethTx, bal: st.ethBal || null }], ethTx: null, ethBal: null, ethRefused: false, txIn: null, inQuote: null });
  };
  /** An earlier (dropped) deposit that DID happen: 1Click has seen its address, or its transaction is mined / known to the node. The hop returns to that quote and follows that deposit (its ZEC comes to the same hop wallet). */
  const resumePrev = async () => {
    for (const pv of prevOf()) {
      const seen = await seenBy1Click(pv.quote.depositAddress); let on = null; try { on = await ctx.eth.status(pv.tx); } catch {}
      if (seen || on === "mined" || on === "pending") {
        say("An earlier ETH deposit did reach the network; following it instead of a new one…");
        await go("DEPOSIT_IN", { prevIn: prevOf().filter(x => x !== pv), inQuote: pv.quote, ethTx: pv.tx, ethBal: pv.bal, txIn: null, ethRefused: false }); return true;
      }
    }
    return false;
  };
  /** 1146 L-1, L-2, I-3: the nonce of an earlier deposit `x` (its bytes, quote and the balance before it was signed) was used by some transaction and 1Click has not shown that deposit. Did the money leave? Judged on a balance read NOW, after the "dead" verdict (a read taken before it can predate the landing).
   *  Nothing is believed without a number: an unreadable balance, a missing baseline and a fall by the amount all hold the hop (a Halt that names when it ends). The hold ends with the quote: after its deadline 1Click no longer swaps that deposit (it refunds it to the stealth address), so the hop goes on and the earlier bytes stay in prevIn.
   *  1149 L-2, the honest limit: prevIn is looked at again only until the new deposit is mined (it is cleared then). A "late" earlier deposit that is indexed after that is NOT looked at again; 1Click refunds a deposit it did not swap to the stealth address, and the Scan shows that balance. -> undefined when the balance shows the money stayed, "late" when the hold ran out */
  const leftOrWait = async (x, deadlineMs) => {
    const { left, now } = await ETH.leftSince(ctx.eth.balance, x.bal, x.quote.amountIn);
    if (!left) return undefined;
    if (Date.now() > deadlineMs) return "late";
    const end = "; this hold ends with that deposit's quote, in " + fmtMS(deadlineMs - Date.now()) + ". Press Continue to check again";
    if (now === null) throw new Halt("could not read the balance to tell whether the earlier ETH deposit landed; nothing new was signed" + end);
    if (x.bal == null) throw new Halt("the balance from before the earlier ETH deposit was not saved, so it cannot be told whether it landed (deposit address " + x.quote.depositAddress + "); nothing new was signed" + end);
    throw new Halt("the nonce of the earlier ETH deposit was used and the balance fell by its amount, so it probably landed (deposit address " + x.quote.depositAddress + "); the node does not show it yet; nothing new was signed" + end);
  };
  const depositEth = async q => {
    if (await seenBy1Click(q.depositAddress)) return false;      // 1Click already has the deposit
    const E = ctx.eth; if (!E) throw new Halt("this page cannot send ETH from the stealth address; nothing was sent");
    if (!st.ethTx && prevOf().length && await resumePrev()) return true;
    if (!st.ethTx) {
      if (Date.now() > q.deadlineMs - 120_000) { await go("QUOTE_IN", { inQuote: null }); return true; }      // quote nearly expired and nothing signed: start over
      let bal = null; if (E.balance) { try { bal = String(await E.balance()); } catch {} }      // what the address held before this signing (1144 L-2: a later "dead" is compared with it)
      if (E.balance && bal === null) throw new Halt("could not read the balance of the stealth address; nothing was signed. Press Continue to try again");      // 1146 I-3: without a baseline a later "dead" could not be checked
      let t; try { t = await E.prepare({ to: q.depositAddress, value: BigInt(q.amountIn) }); } catch (e) { throw e && e.short ? new Halt(e.message) : e; }
      const pv = prevOf()[prevOf().length - 1];
      if (pv && String(t.nonce) !== String(pv.tx.nonce)) {      // 1144 M-2: a replacement must take the nonce of the dropped bytes. A later nonce means the chain moved on: either those bytes landed in between, or the nonce was taken by another transaction
        const old = prevOf().filter(x => String(x.tx.nonce) !== String(t.nonce)), sts = [];      // 1146 I-2: every earlier entry with a nonce below t's, not only the last
        for (const x of old) sts.push(await E.status(x.tx).catch(() => null));
        if (sts.some(o => o === "mined" || o === "pending")) { if (await resumePrev()) return true; throw new Halt("an earlier ETH deposit is on the network; following it. Press Continue"); }
        if (sts.some(o => o !== "dead" && o !== "failed")) throw new Halt("the address's transaction count moved but the earlier ETH deposit cannot be told apart from another transaction; nothing new was signed. Press Continue to check again");
        if (sts.includes("dead") && await resumePrev()) return true;      // 1145 L-2: same checks as the dead path below before an earlier deposit is forgotten
        const late = [];
        if (E.balance) for (let i = 0; i < old.length; i++) if (sts[i] === "dead" && await leftOrWait(old[i], old[i].quote.deadlineMs) === "late") late.push(old[i]);      // 1146 L-1: a fresh balance, read after the verdicts
        st.prevIn = prevOf().filter(x => !old.includes(x) || late.includes(x));      // can never be mined / reverted: the later nonce is safe (saved with t below)
      }
      st.ethTx = t; st.ethBal = bal; await save();      // recorded BEFORE it can leave the device
    }
    if (!st.txIn) {
      const s0 = await E.status(st.ethTx);
      if (s0 === "dead") {
        if (await resumePrev()) return true;      // the nonce may have been used by a dropped earlier deposit of ours
        if (await seenBy1Click(q.depositAddress)) return false;      // 1144 L-2: a lagging node can count the nonce before it serves the receipt, and 1Click may have seen the deposit meanwhile
        if (E.balance) await leftOrWait({ bal: st.ethBal, quote: q }, q.deadlineMs);      // the balance fell by the deposit amount since signing: money left the address, so it is not "never mined" (1146 L-2: until the quote ends)
        await dropEth("The earlier ETH deposit can never be mined (its nonce was used by another transaction); starting again with a new quote…"); return true;
      }
      if (s0 === "failed") { st.ethTx = null; st.ethBal = null; await save(); throw new Halt("the ETH deposit transaction reverted; nothing moved. Press Continue to try again"); }
      if (s0 === "unsent") {
        if (Date.now() > q.deadlineMs - 120_000 || st.ethRefused) {      // 1144 M-2: not on the network and its nonce is free: it can be given up (a replacement takes the same nonce, so only one can land)
          await dropEth(st.ethRefused ? "The network refused the saved ETH deposit; starting again with a new quote and a new transaction…" : "The saved ETH deposit was never sent and its quote is about to expire; starting again with a new quote…"); return true;
        }
        say("Sending the ETH deposit from the stealth address…");
        try { await E.send(st.ethTx); } catch (e) { if (ETH.refused(e)) { if (ETH.mayStillLand(e) && prevOf().length && await resumePrev()) return true; st.ethRefused = ETH.definiteRefusal(e); await save();      // 1146 L-5: "replacement underpriced" with an earlier deposit given up most likely means that deposit is pending in this node
          throw new Halt("the network refused the ETH deposit (" + oneLineErr(e) + "); the signed transaction is kept. Press Continue to check again"); } throw e; }      // kept until the next pass asks the chain again: a refusal worded "nonce too low" is not a refusal (it was mined after all) and is never counted here
      }
      st.txIn = st.ethTx.hash; await save();
    }
    let got; try { got = await ctx.waitReceipt(st.txIn, rc => rc.ok && String(rc.hash).toLowerCase() === st.ethTx.hash.toLowerCase()); }      // the hash binds the nonce, the destination and the amount of THIS transaction
    catch (e) { st.txIn = null; await save(); throw e; }      // 1144 L-1: not mined in time: the next pass asks the chain again (and re-sends the SAME bytes if they were dropped); st.ethTx stays
    if (!got.ok) { st.txIn = null; if (!got.unexpected) { st.ethTx = null; st.ethBal = null; } await save(); throw new Halt(got.unexpected ? "the receipt does not belong to the ETH deposit we signed; nothing was recorded as sent. Press Continue to check again" : "the ETH deposit transaction reverted; nothing moved. Press Continue to try again"); }
    st.prevIn = null; await save();      // this deposit is mined: every dropped one has this nonce or a lower one, so none can land (1149 L-2: a "late" one is no longer looked at; see leftOrWait)
    await PW.submitDeposit({ base, txHash: st.txIn, depositAddress: q.depositAddress, fetchFn: fIn }).catch(() => {});
    return false;
  };
  const H = {
    async QUOTE_IN() {
      if (!st.inQuote) {
                // audit 1183 L-1: the fee is the one the user saw at Confirm (st.feeBps, null / absent = none), never the live config; only the recipient is read from it
        const tIn = await taddr(0), req = reqIn({ chain: ctx.chain, amount: BigInt(st.amount), tAddr: tIn, stealth: st.stealth, dry: st.dry, rand: ctx.rand, asset: st.asset, route: "max", fees: st.feeBps ? { maxBps: st.feeBps, appFeeRecipient: privateFee.appFeeRecipient } : null });
        const info = quoteInfoOf(await PW.requestQuote({ base, fetchFn: fIn, req }), req);
        if (st.previewZec && Number(info.amountOut) < Number(st.previewZec) * (1 - QUOTE_TOL)) throw new Halt("the quote delivers clearly less Zcash than the preview showed (" + info.amountOut + " against " + st.previewZec + " zatoshi); nothing was sent. Press Continue to ask for a new quote, or dismiss this transfer");      // audit 1183 L-2
        if (!okSize(BigInt(info.amountOut))) throw new Halt("too small for the Zcash route: it would deliver only " + info.amountOut + " zatoshi; nothing was sent");
        st.tIn = tIn; st.inQuote = info; await save();
      }
      await go("DEPOSIT_IN");
    },
    async DEPOSIT_IN() {
      if (st.dry) return go("WAIT_T");                           // dry hops never sign or relay
      const q = st.inQuote;
      if (!st.relayed) {
        if (st.asset === "ETH") { if (await depositEth(q)) return; }
        else if ((await status(q.depositAddress, fIn)) === PENDING) { // not seen by 1Click yet
          if (!st.auth && Date.now() > q.deadlineMs - 120_000) return go("QUOTE_IN", { inQuote: null });      // quote nearly expired and nothing signed: start over
          const spent = st.auth && !st.txIn && ctx.balance && (await ctx.balance()) < BigInt(q.amountIn);       // authorization used but the answer got lost
          let skip = !!spent;
          if (skip && ctx.authUsed) { let u; try { u = await ctx.authUsed(st.stealth, st.auth.nonce); } catch (e) { throw new Halt("could not check on chain whether the deposit authorization was used (" + oneLineErr(e) + "); nothing new was sent"); } if (u === false) skip = false; }   // 1105 L-2: "cannot tell" stops, it is not "already spent"   // 1088 L-3: a low or missing balance reading alone is no proof; the chain must say the nonce was used (else the SAME authorization is sent again, which is safe)
          if (!skip && st.auth && !st.txIn && st.auth.validBefore * 1000 <= Date.now()) {
            // M-1: the saved authorization has expired. It may still have been settled. A new one (new nonce) is allowed ONLY if the chain says this nonce was never used.
            let used; try { used = ctx.authUsed ? await ctx.authUsed(st.stealth, st.auth.nonce) : undefined; } catch (e) { throw new Halt("could not check the earlier authorization on chain (" + e.message + "); nothing new was signed"); }
            if (used === true) skip = true;                      // settled: the deposit exists, only wait for 1Click
            else if (used === false) return go("QUOTE_IN", { auth: null, inQuote: null });    // expired and unused: a fresh quote, then a fresh authorization
            else throw new Halt("cannot tell whether the earlier authorization was used; nothing new was signed");
          }
          if (!skip) {
            if (!st.auth) {
              st.auth = PW.signTransferAuth({ chain: ctx.chain, priv: ctx.priv, from: st.stealth, to: q.depositAddress, value: BigInt(q.amountIn), validBefore: Math.min(Math.floor(Date.now() / 1000) + 3600, Math.floor(q.deadlineMs / 1000) - 30), nonce: ctx.randomNonce() });     // 1088 M-3: never valid past the quote
              await save();                                      // recorded BEFORE it can leave the device
            }
            if (st.txIn && !/^0x[0-9a-fA-F]{64}$/.test(String(st.txIn))) { st.txIn = null; await save(); }      // 1105 M-1: a malformed hash saved by an older build would fail every resume
            if (!st.txIn) { say("Sending through the relayer…"); st.txIn = await relay(); await save(); }
            if (st.txIn) {
              const want = rc => hasTransfer(rc, { token: ctx.chain.token.address, from: st.stealth, to: q.depositAddress, value: BigInt(q.amountIn) }) && hasAuthUsed(rc, { token: ctx.chain.token.address, authorizer: st.stealth, nonce: st.auth.nonce });      // 1111 I-1 / 1109 L-1: bound to THIS signed request      // 1105 M-1: it must be THIS transfer, not any successful transaction
              const got = await ctx.waitReceipt(st.txIn, want);
              if (!got.ok) { st.txIn = null; await save(); throw new Halt(got.unexpected ? "the transaction the relayer named does not contain the deposit transfer; nothing was recorded as sent. Press Continue to check again" : "the deposit transfer reverted; nothing moved"); }   // the SAME authorization stays saved: it is public now and may still be valid
              await PW.submitDeposit({ base, txHash: st.txIn, depositAddress: q.depositAddress, fetchFn: fIn }).catch(() => {});
            }
          }
        }
        st.relayed = true; await save();
      }
      const fin = await poll(q.depositAddress, "Swap to ZEC", 40 * 60_000, fIn); await go(afterIn(fin.status).step, afterIn(fin.status));
    },
    async WAIT_T() {
      const need = st.attempt || st.rebuilt || !st.inQuote ? MIN_SHIELD : BigInt(st.inQuote.minOut) * 9n / 10n, ta = ctx.getUtxos ? await taddr(st.attempt) : null;
      let last = null, utxo = null, k = 0;
      // 1) arrival: the cheap lightwalletd UTXO query decides (1 s) and gives the exact block; the slow wallet sync is only a second opinion (first pass, then every 6th)
      await until("ZEC to arrive", 45 * 60_000, async () => {
        utxo = ta ? await utxoOf(ta) : undefined; if (utxo && utxo.sum >= need) return true;
        if (utxo === undefined || k++ % 6 === 0) { last = await bal(st.attempt); return last.t >= need || last.o >= ZC.minIn; }
        return false;
      });
      if (!(last && last.o >= ZC.minIn && last.t < MIN_SHIELD)) {   // coins on the t-address: they become spendable only after T_CONFS confirmations
        if (st.tSeenHeight == null) { st.tSeenHeight = utxo && utxo.height ? utxo.height - 1 : await tip(); st.tSeenAt = Date.now(); await save(); }   // the block of the deposit when known (it counts as confirmation 1), else the tip when first seen
        const t0 = Date.now(); let miss = 0, listed = !!(utxo && utxo.sum >= need);      // listed: the UTXO list itself showed the deposit, so only then can its later absence mean a reorg (a list that never showed it proves nothing)
        for (;;) {
          // 1129 F-4: the deposit is looked at again on every beat. If it moved to a later block (a reorg) the confirmations count from there; if it is gone (three empty answers in a row: one answer proves nothing) the hop goes
          // back to waiting for the ZEC to arrive instead of shielding on stale numbers.
          if (ta) { const u = await utxoOf(ta);
            if (u && u.sum >= need) { miss = 0; listed = true; if (u.height && u.height - 1 > st.tSeenHeight) { st.tSeenHeight = u.height - 1; st.tSeenAt = Date.now(); await save(); } }
            else if (u && listed && ++miss >= 3) { st.tSeenHeight = null; st.tSeenAt = null; await save(); say("The ZEC deposit is no longer on the Zcash chain (a reorg?); waiting for it to arrive again…"); return go("WAIT_T"); } }
          const n = Math.max(0, Math.min(T_CONFS, (await tip()) - st.tSeenHeight)); if (n >= T_CONFS) break;
          if (Date.now() - t0 > 45 * 60_000) throw new Halt("Zcash confirmations are taking too long");
          say("Waiting for Zcash confirmations (" + n + "/" + T_CONFS + ") · ~" + Math.max(1, Math.round((T_CONFS - n) * 1.25)) + " min");
          await sleep(beatMs);                                   // 30.10: one beat (5 s), so the shield starts within 5 s of the last confirmation
        }
      }
      await go("SHIELD");
    },
    async SHIELD() {
      const i = st.attempt, t0 = Date.now();
      for (;;) {
        const b = await bal(i); if (b.t < MIN_SHIELD) { if (st.shieldTry) { st.shieldTry = null; st.shieldAcct = null; await save(); } break; }     // nothing left to shield (already sent / mined: a resume skips this). 1122 L-2: the marker is cleared here too
        if (st.shieldTry && st.shieldAcct != null && st.shieldAcct !== i) { st.shieldTry = null; st.shieldAcct = null; await save(); }      // 1122 L-2: the marker belongs to one account
        if (st.shieldTry && Date.now() - st.shieldTry < 15 * 60_000) { say("Waiting to see whether the earlier shield broadcast went out… " + Math.round((Date.now() - st.shieldTry) / 1000) + " s"); await sleep(10000); continue; }     // 1111 L-3: an earlier broadcast got no answer and may still have gone out: no second shield for 15 min
        try {
          say("Shielding: preparing the transaction…"); const w = await wallet(), seed = await wc(() => mnemonicSeed(mn), 30000, "Seed derivation");      // 1122 I-2
          let p = await wc(() => w.pczt_shield(st.accts[i]), 120000, "Shield preparation");
          p = await withTimeout(Promise.resolve().then(() => Z.pczt_sign(ZC.network, p, new Z.UnifiedSpendingKey(ZC.network, seed, i), new Z.SeedFingerprint(seed))), 120000, "Shield signing");
          const tp = Date.now(), iv = setInterval(() => say("Shielding: building the zero-knowledge proof · " + Math.round((Date.now() - tp) / 1000) + " s"), beatMs); say("Shielding: building the zero-knowledge proof…");
          let pr; try { pr = await withTimeout(w.pczt_prove(p, null), 10 * 60_000, "Shield proof"); } finally { clearInterval(iv); }
          say("Shielding: sending to the Zcash network…");
          st.shieldTry = Date.now(); st.shieldAcct = i; await save();      // 1122 L-2: "may have gone out" is recorded BEFORE the broadcast, so a failing wallet save afterwards or any non-definite error leaves it armed
          try { await wc(() => w.pczt_send(pr), 120000, "Shield broadcast"); } catch (e2) { if (/InsufficientFunds/.test(String((e2 && e2.message) || e2))) { st.shieldTry = null; st.shieldAcct = null; await save(); } throw e2; }      // a definite "not spendable yet" refusal sent nothing
          await saveWallet(); st.shieldTry = null; st.shieldAcct = null; st.shieldDone = true; await save(); break;
        } catch (e) {
          if (!/InsufficientFunds/.test(String((e && e.message) || e))) throw e;          // coins not spendable yet (confirmations): wait and try again
          if (Date.now() - t0 > 30 * 60_000) throw new Halt("The ZEC has arrived but is not spendable yet. Press Continue in a few minutes.");
          say("Waiting for the ZEC to become spendable in the wallet… " + Math.round((Date.now() - t0) / 1000) + " s"); await sleep(10000);
        }
      }
      const tShield = ctx.getUtxos ? await taddr(i) : null;
      let lastB = null, nothing = 0, back = false;
      await until("the shielded balance (1 confirmation; if the deposit never arrived or was reorged away, press Continue to look again, or Return money)", 40 * 60_000, async () => {
        if (tShield) { const u = await utxoOf(tShield); if (u && u.sum >= MIN_SHIELD) { nothing = 0; return false; } }           // the shield is not mined yet (the t-coins are still there): no need for a slow wallet sync
        const x = await bal(i); await saveWallet(); lastB = x;
        // 1129 F-4: neither transparent nor shielded ZEC (and no shield of ours may be in flight): the deposit was reorged away. Two such reads in a row send the hop back to WAIT_T.
        if (!st.shieldDone && !st.shieldTry && x.t < MIN_SHIELD && x.o < ZC.minIn && x.p === 0n) { if (++nothing >= 2) { back = true; return true; } } else nothing = 0;
        return x.o >= ZC.minIn && x.p === 0n && x.t < MIN_SHIELD;
      }, 10000);
      if (back) return go("WAIT_T", { tSeenHeight: null, tSeenAt: null });
      if (partsOn()) { const p = P(); p.acct = i; p.refundAcct = null; p.at = Date.now() + delayMs(ctx.rand); await go("DELAY", { delayUntil: p.at }); }      // a refunded part is shielded again: short own delay, then sent from this account
      else if (st.mode) {                                        // H-1: split the shielded balance into random parts, each with its own random time
        const parts = planParts({ orchard: (lastB || await bal(i)).o, reserve: BigInt(st.reserve), mode: st.mode, rand: ctx.rand, now: Date.now(), acct: i });
        await go("DELAY", { parts, partIdx: 0, delayUntil: parts[0].at, shieldedAt: Date.now() });
      } else await go("DELAY", { delayUntil: Date.now() + delayMs(ctx.rand) });         // state of the old code: one out-leg
    },
    async DELAY() {
      ctx.interactive = false;      // 1139 L-1: the user is not at the screen during the wait; only a quote fetched right after the click (or a Continue that starts at QUOTE_OUT) may open the dialog
      const at = () => partsOn() ? P().at : st.delayUntil, lbl = partsLabel(st);
      if (partsOn()) st.delayUntil = P().at;
      while (Date.now() < at()) { const left = at() - Date.now(); say((lbl ? lbl + ": waiting " : "Waiting ") + Math.ceil(left / 1000) + " s to break the timing link…"); await sleep(Math.min(left > 120_000 ? 10000 : 5000, left)); }
      await go("QUOTE_OUT");
    },
    async QUOTE_OUT() {
      const p = P();
      if (partsOn() && !p.tx && !p.raw && !p.tries) {             // a part has ended for good while this one was waiting: nothing new is sent (as in the sequential build), the open swaps are followed to their end
        const f = failedPart(st); if (f >= 0 && f !== (st.partIdx || 0)) return openParts(st).length ? go("WAIT_SWAPS") : go("FAILED", { result: st.parts[f].status });
      }
      if (p.quote && (p.raw || Date.now() < p.quote.deadlineMs - 120_000)) return go("SEND_OUT");
      if (st.waitExpiry) { await until("the earlier unsent Zcash transaction to expire", 70 * 60_000, async () => (await tip()) > st.waitExpiry); st.waitExpiry = null; await save(); }
      const reserve = BigInt(p.reserve || st.reserve);
      let lastB = null;      // 1129 F-3: the balance the wait just read is used for the quote; a second full wallet sync (minutes) would add nothing
      if (partsOn()) await until("the shielded change to confirm", 40 * 60_000, async () => { const x = await bal(p.acct); lastB = x; return x.p === 0n && x.o >= (p.tries ? ZC.minIn : BigInt(p.amount)) + reserve; }, 10000);
      const b = lastB || await bal(p.acct), amount = partsOn() && !p.tries ? BigInt(p.amount) : outAmount(b.o, reserve);
      if (!amount || amount < ZC.minIn) throw new Halt("only " + b.o + " zatoshi are shielded, below the 1Click minimum; they stay in the hop wallet");
      if (partsOn() && p.refundAcct == null) { p.refundAcct = await allocAcct(); await save(); }            // a fresh hop t-address per part and attempt: the refund address is never reused
      const refundT = await taddr(partsOn() ? p.refundAcct : st.attempt + 1), req = reqOut({ dest: ctx.dest, amount, recipient: st.recipient, refundT, rand: ctx.rand, asset: st.asset });
      const info = quoteInfoOf(await PW.requestQuote({ base, fetchFn: fOut, okDeposit: isT, req }), req);
      // 31.10: a part whose swap has not ended yet counts at its quoted amountOut (paid or open), so the loss is not overstated; a part refunded and not re-sent yet, or not sent yet, is ZEC still to send
      const cur = st.partIdx || 0, others = partsOn() ? st.parts.map((x, i) => [x, i]).filter(([, i]) => i !== cur) : [];
      const paid = others.filter(([x]) => ["paid", "open"].includes(partState(x)) && x.quote).reduce((a, [x]) => a + Number(x.quote.amountOut), 0);
      const left = others.filter(([x]) => ["unsent", "refund"].includes(partState(x))).reduce((a, [x]) => a + BigInt(x.amount), 0n) + amount;
      const loss = st.rebuilt ? 0 : projectedLoss({ amountIn: st.amount, inDec: assetOf(ctx.chain, st.asset).decimals, outDec: assetOf(ctx.dest, st.asset).decimals, paidOut: paid, rate: Number(info.amountOut) / Number(amount), zatsLeft: left }), cap = ctx.maxLoss == null ? MAX_LOSS : ctx.maxLoss;
      const rate = Number(info.amountOut) / Number(amount);
      // 1138 L-3 / C2 / I-1: pressing "Confirm private transfer" on the preview IS the approval of the preview's total cost (st.approvedLoss). Over the cap, a quote passes silently while its
      // projected loss stays within that approved figure + QUOTE_TOL. Beyond it: a run the user just started by clicking (ctx.interactive) shows the dialog; a timer-driven run (a DELAY that ended,
      // an auto-retry) never opens a modal, it halts. DELAY clears ctx.interactive, so a click-started run that waited through a DELAY halts too. A record with no approvedLoss (older build) follows the same rule, with its stored quoteRate as the only silent pass.
      const approved = Number.isFinite(st.approvedLoss) ? st.approvedLoss : null;
      const silentOk = approved !== null ? loss <= approved + QUOTE_TOL : (st.quoteRate > 0 && rate >= st.quoteRate * (1 - QUOTE_TOL));
      if (!st.rebuilt && loss > cap && !silentOk) {
        const over = "the quote would lose " + (loss * 100).toFixed(1) + "% of the amount in total, above the " + (cap * 100).toFixed(1) + "% limit" + (approved !== null ? " and above the " + (approved * 100).toFixed(1) + "% you approved" : "") + "; nothing was sent, the ZEC stays shielded";
        if (!ctx.interactive || typeof ctx.confirmLoss !== "function") throw new Halt("Quote above what you approved: press Continue transfer to review it (" + over + ")");
        if (!(await ctx.confirmLoss({ loss, cap, approved, amount, zatsLeft: left, amountOut: BigInt(info.amountOut), rate, recipient: st.recipient, destSymbol: assetOf(ctx.dest, st.asset).symbol, destDecimals: assetOf(ctx.dest, st.asset).decimals }))) throw new Halt(over + ". Press Continue transfer to see a new quote, or Return money");
        st.quoteRate = rate; st.approvedLoss = loss; await save();
      }
      if (st.rebuilt && !(st.quoteRate > 0 && rate >= st.quoteRate * (1 - QUOTE_TOL))) {      // 1133 L-5: nothing bounds a bad quote of a rebuilt record (the original amount is unknown), so the user sees it against what was found and confirms before any payout. 1136 F-3b: the approval is a RATE; a later quote (after an expiry or refund) that is worse by more than QUOTE_TOL asks again
        if (typeof ctx.confirmQuote !== "function") throw new Halt("this rebuilt transfer needs your confirmation of the quote, and this page cannot ask for it; nothing was sent, the ZEC stays shielded");
        if (!(await ctx.confirmQuote({ zecFound: BigInt(st.zecFound || 0), amount, zatsLeft: left, amountOut: BigInt(info.amountOut), recipient: st.recipient, destSymbol: assetOf(ctx.dest, st.asset).symbol, destDecimals: assetOf(ctx.dest, st.asset).decimals }))) throw new Halt("the quote was not confirmed; nothing was sent, the ZEC stays shielded. Resume to see a new quote");
        st.quoteRate = rate; await save();
      }
      p.quote = info; p.tx = null; p.raw = null; p.expiry = null; await go("SEND_OUT");
    },
    async SEND_OUT() {
      const p = P(), oq = p.quote, s0 = partsOn() ? partState(p) : null;
      if (!p.tx && (await status(oq.depositAddress, fOut)) === PENDING) {        // 1Click has not seen the ZEC yet
        const w = await wallet(), stale = Date.now() > oq.deadlineMs - 60_000;
        let send = true;
        if (p.raw && (stale || (p.expiry && (await tip()) > p.expiry))) {         // M-3: the quote or the signed transaction has expired. Only start over if the transaction is provably not out.
          const kn = await known(p.raw);
          if (kn === true) send = false;                                           // it went out after all: carry on with it
          else if (kn === false) { st.waitExpiry = p.expiry || null; p.raw = null; p.expiry = null; p.quote = null; return go("QUOTE_OUT"); }
          else throw new Halt("cannot tell whether the earlier ZEC transaction went out; not creating another");
        } else if (!p.raw && stale) { p.quote = null; return go("QUOTE_OUT"); }
        if (send) {
          if (!p.raw) {
            let proposal; try { proposal = await wc(() => w.propose_transfer(st.accts[p.acct], oq.depositAddress, BigInt(oq.amountIn)), 120000, "Zcash fee proposal"); }
            catch (e) {
              const r = BigInt(p.reserve || st.reserve);
              if (isTimeout(e) || !/insufficient|fee|funds/i.test(String((e && e.message) || e))) throw e;                              // 1088 L-2: only a fee shortfall doubles the reserve; sync / network errors just retry
              if (r >= RESERVE * 8n) throw new Halt("the Zcash fee does not fit even with a reserve of " + r + " zatoshi (" + e.message + ")");   // ... and never without bound
              p.reserve = (r * 2n).toString(); p.quote = null;
              if (partsOn()) { p.amount = (BigInt(p.amount) - r).toString(); if (BigInt(p.amount) < ZC.minIn) throw new Halt("the Zcash fee does not fit into this payout part (" + e.message + ")"); }
              await go("QUOTE_OUT"); throw new Halt("the Zcash fee did not fit; resume to try with a bigger reserve (" + e.message + ")");
            }
            p.raw = hex(await wc(() => w.create_proposed_transactions(proposal, mn, p.acct), 120000, "Zcash transaction build")).slice(2); p.expiry = (await tip()) + TX_EXPIRY_DELTA; await saveWallet();      // txid(s) recorded and the wallet saved BEFORE broadcasting
          }
          try { await wc(() => w.send_authorized_transactions(unhex(p.raw)), 120000, "Zcash broadcast"); }
          catch (e) {                                                              // M-2: only a clean return counts as sent. Any error: ask the network whether the txid is known.
            const kn = await known(p.raw);
            if (kn === true) { /* already in the mempool / chain: fine */ }
            else if (kn === false) throw e;                                        // not known: a real failure, the retry rebroadcasts
            else throw new Halt("the broadcast failed and the network could not say whether the transaction is known (" + String((e && e.message) || e) + ")");
          }
        }
        p.tx = txidOf(p.raw); if (partsOn()) { p.status = AWAIT; p.sentAt = Date.now(); }      // tx and "awaiting" are saved together: a record never shows a sent part as unsent or as refunded
        await save();
        await PW.submitDeposit({ base, txHash: p.tx, depositAddress: oq.depositAddress, fetchFn: fOut }).catch(() => {});
      }
      if (!partsOn()) {                                                          // an old (v1) record: one out-leg, followed to its end here as before
        const fin = await poll(oq.depositAddress, "Swap from ZEC", 90 * 60_000, fOut);
        const t = (((fin.swapDetails || {}).destinationChainTxHashes) || [])[0], pay = t && t.hash ? { hash: String(t.hash), url: String(t.explorerUrl || "") } : null;
        const a = afterOut(st, fin.status); if (a.step === "DONE") { if (pay) a.payoutTx = pay; a.doneAt = Date.now(); } return go(a.step, a);
      }
      // 31.10: the ZEC is sent and submitted: mark the swap awaiting and move on without waiting for it. An old record (tx saved, no status) lands here too and is simply followed from now on.
      if (!p.tx && p.raw) p.tx = txidOf(p.raw);
      if (s0 === "unsent" || s0 === "open") { p.status = AWAIT; p.sentAt = p.sentAt || Date.now(); }
      await advance();
    },
    async WAIT_SWAPS() {                                           // everything is sent: follow every open swap to its end; a REFUNDED one goes back through the retry path (nextStep)
      const t0 = Date.now();
      for (;;) {
        await swapTick(true, true);
        const o = openParts(st); if (!o.length || (nextStep(st).step !== "WAIT_SWAPS")) return advance();
        for (const i of o) {
          const p = st.parts[i]; if (!p.quote || !p.quote.depositAddress) throw new Halt(partTag(i) + ": no deposit address is saved, so its swap cannot be followed here");
          if (!p.sentAt) { p.sentAt = Date.now(); await save(); }
          if (Date.now() - Math.max(p.sentAt, runAt) > 90 * 60_000) throw new Halt(partTag(i) + ": the swap has not finished after 90 min; check it later with deposit address " + p.quote.depositAddress + ". Press Continue to follow it again");
        }
        const i = o[0], errs = swapErrs.get(i) || 0, since = fmtMS(Date.now() - Math.max(st.parts[i].sentAt || t0, runAt));
        say(errs >= 3 ? "Problem: cannot reach NEAR Intents · retrying · " + partTag(i) : "Waiting for " + partTag(i) + " to be delivered · The swap is processing · " + since);      // a heartbeat on every round: the card never reads "no update" during a normal swap
        await rawSleep(4000);
      }
    },
  };
  for (st.err = null, st.halted = false; !DONE_STEPS.has(st.step) && st.step !== ctx.stopAt;) {
    await swapTick();      // swaps of parts already sent are followed between steps (and a resume looks at once: the first call is never throttled)
    if (st.dry && !["QUOTE_IN", "DEPOSIT_IN"].includes(st.step)) { st.err = "dry run stops here"; break; }
    try { await retry(() => H[st.step](), { sleep }); } catch (e) { st.err = e.message || String(e); st.halted = e instanceof Halt; break; }   // halted = a deliberate stop (checks); otherwise a transient failure the app may retry
  }
  await save(); say(st.err || progressText(st));
  return st;
}

/** 1088 L-6: a finished transfer must not keep the stealth -> hop address -> recipient link (nor the wallet / viewing key) in plaintext. Leaves only what findHop / startHop need.
 *  Called by the app once the result has been shown (not inside runHop: the caller and tests still read the full state). */
export async function scrubFinished(store, stealth, chainKey) {
  const f = await findHop(store, stealth, chainKey); if (!f || !["DONE", "FAILED_IN"].includes(f.rec.st.step)) return false;
  const st = f.rec.st; await store.put(f.key, { st: { v: st.v, n: st.n, ...(st.deriv ? { deriv: st.deriv } : {}), stealth: st.stealth, chain: st.chain, dest: st.dest, asset: st.asset, step: st.step, result: st.result, doneAt: st.doneAt, amount: st.amount, hidden: st.hidden, scrubbed: true,
    ...(st.step === "FAILED_IN" ? { inDeposit: st.inQuote && st.inQuote.depositAddress, txIn: st.txIn } : {}) }, db: null });   // 1105 L-6: support needs the in-leg deposit address and hash
  return true;
}

// ---------------------------------------------------------------- recovery from the chain when the browser lost its hop record (1130 G)
// The hop seed is a pure function of the stealth key (entropyFor), so the transparent addresses of hop wallet n can be rebuilt from the keys alone and asked for UTXOs (one cheap lightwalletd call each, no wallet sync).
/** Looks for ZEC on the hop t-addresses of hop wallets n < the chain's prior hop count (ctx.priorHops; unknown -> n < LOST_N), at most the newest LOST_MAX_N of them, accounts 0..scanAccts()-1, SCAN_INDEXES indexes each.
 *  ctx = { store, stealth, priv, words, getUtxos(addr), sleep?, gapMs?, accts?, priorHops? }. Only a wallet n that has a LOCAL hop record is left alone (the record knows its own wallet); when every n is
 *  covered by a record -> { skipped: "record" }. Queries are spaced by gapMs (default 150 ms) so a page of payments does not hammer the proxy.
 *  -> { skipped } | { found: [{ n, account, index, addr, value, height, latest, pending }], total, truncated (a UTXO list was cut), capped + lo + top (wallets lo..top-1 were looked at; older exist when capped; ctx.before scans below a given n), maxLocal } for the wallet n with the most ZEC | { error }.
 *  height = oldest confirmed output, latest = newest (0 when any output is unconfirmed), pending = some output is in the mempool; maxLocal = highest local record n (-1 none): a find below it cannot be adopted (findHop takes the highest key).
 *  Keys and mnemonics are never logged or returned. */
export const LOST_N = 4, LOST_MAX_N = 8, LOST_MIN_AGE = 100;      // LOST_MIN_AGE: blocks (~2 h at 75 s) a hop's t-address output must be old before a lost-record card may act on it: a hop running on another device finishes well inside that
const nsUnder = async (store, p) => (await store.keys()).filter(k => k.startsWith(p) && /^[0-9]+$/.test(k.slice(p.length))).map(k => Number(k.slice(p.length)));
const keyNs = (store, stealth, chainKey) => { const d = derivKey(chainKey); return nsUnder(store, (d ? d + ":" : "") + stealth.toLowerCase() + "#"); };      // every key of the derivation, whatever the record holds
/** The n of the local records that COVER the wallets derived for `chainKey`, the same records findHop would show (audit 1184 F2 / 1183 L-3): rh / none: the legacy "<stealth>#<n>" keys, except a record that names another chain
 *  (a Base-labelled legacy one) or has no st; another chain: its "<chain>:<stealth>#<n>" keys that hold a record with st. A key that does not cover its wallet is scanned for funds like any other. */
export const localNs = async (store, stealth, chainKey) => { const d = derivKey(chainKey), out = [];
  for (const n of await keyNs(store, stealth, chainKey)) { const rec = await store.get(recKey(stealth, n, d)); if (rec && rec.st && (d || !(rec.st.chain && rec.st.chain !== LEGACY_DERIV))) out.push(n); }
  return out; };
/** Every local record n of this stealth that counts against a new hop on `chainKey`: its own keys AND the legacy keys, whatever they are labelled (a foreign-labelled record still occupies its key). Only ever raises n. */
export const localNsAll = async (store, stealth, chainKey) => [...await keyNs(store, stealth, chainKey), ...(derivKey(chainKey) ? await keyNs(store, stealth) : [])];
/** The hop wallets n to look at: the newest LOST_MAX_N below `before` (default: the prior hop count, LOST_N when unknown), without the ones that have a local record. 1136 F-2: lo..top-1 is the range
 *  looked at and capped (lo > 0) says older wallets exist below it; asking again with before = lo reaches them. -> { ns, lo, top, capped, maxLocal } */
export const lostRange = (priorHops, local, before = null) => {
  const ok = x => Number.isInteger(x) && x >= 0, top = ok(before) ? before : ok(priorHops) ? priorHops : LOST_N, lo = Math.max(0, top - LOST_MAX_N), all = []; for (let n = lo; n < top; n++) all.push(n);
  return { ns: all.filter(n => !local.includes(n)), lo, top, capped: lo > 0, unknown: !ok(before) && !ok(priorHops), maxLocal: local.length ? Math.max(...local) : -1 };      // 1181 L-5: unknown = the count was not read, so LOST_N is a guess and more wallets may exist
};
/** 1181 M-1: lostRange plus the derivation of the chain: targets = [{ n, deriv }], deriv = the chain's (undefined on rh / no chain, so rh scans exactly as before). 1182 L-1: a non-rh chain looks at its own
 *  chain-derived wallets ONLY; the one legacy-derived hop made on Base before 1181 was a completed test hop (nothing to recover), and its wallet equals an rh hop wallet of the address (audit/stealthpay-v3-residuals.md). */
export const lostPlan = (priorHops, localOwn, before = null, chainKey) => {
  const d = derivKey(chainKey), rg = lostRange(priorHops, localOwn, before);
  return { ...rg, targets: rg.ns.map(n => ({ n, deriv: d })) };
};
/** M-1 (1133): is any output of the finding too young to be sure no hop on another device is still working on it? An unconfirmed output, an unknown tip or an unknown height all count as young. */
/** The age facts of one set of outputs (heights from the proxy): oldest confirmed, newest (0 when any is unconfirmed), any in the mempool. */
export const outputAge = set => { const hs = set.map(u => u.height), conf = hs.filter(h => h > 0); return { height: conf.length ? Math.min(...conf) : 0, latest: conf.length === hs.length ? Math.max(...conf) : 0, pending: conf.length < hs.length }; };
export const lostYoung = (found, tip) => !Number.isFinite(tip) || found.some(x => x.pending || !(x.latest > 0) || !(tip - x.latest >= LOST_MIN_AGE));
/** L-4 (1133): Continue shields ONE account, so it is only offered when all the ZEC is on that account (index 0); otherwise Return money, which sweeps every account in rounds. -> account | null */
export const lostContinueAcct = found => found.length && found.every(x => x.account === found[0].account && x.index === 0) ? found[0].account : null;
/** I-4 (1133): the EVM block of a payment is the birthday anchor for the Orchard note; the same stealth address can appear in several announcements, and the note cannot predate the FIRST of them. */
export const firstBlock = (rows, stealth) => { const bs = rows.filter(r => r.stealth.toLowerCase() === stealth.toLowerCase() && r.block > 0).map(r => r.block); return bs.length ? Math.min(...bs) : null; };
export async function findLostFunds(ctx) {
  const ZR = await import("./zec-return.js"), sleep = ctx.sleep || sleepMs, gap = ctx.gapMs ?? 150, accts = ctx.accts || scanAccts(null);
  const ck = ctx.chain && ctx.chain.key, { targets, lo, top, capped, unknown, maxLocal } = lostPlan(ctx.priorHops, await localNs(ctx.store, ctx.stealth, ck), ctx.before, ck);      // priorHops (AuthorizationUsed count of the address) bounds n when known: no authorization, no hop
  if (!targets.length && maxLocal >= 0) return { skipped: "record", lo, top, capped, unknown, maxLocal };
  let best = null, truncated = false;
  try {
    for (const { n, deriv } of targets) {
      const seed = await withTimeout(mnemonicSeed(await mnemonicFor(ctx.priv, ctx.words, n, deriv)), 30000, "Seed derivation"), found = [];
      for (let a = 0; a < accts; a++) for (let i = 0; i < SCAN_INDEXES; i++) {
        const key = ZR.deriveT(seed, ZR.tPath(a, i)), raw = await ctx.getUtxos(key.addr); if (raw.truncated) truncated = true;
        const set = ZR.sweepSet(raw);
        if (set.length) found.push({ n, ...(deriv ? { deriv } : {}), account: a, index: i, addr: key.addr, value: set.reduce((s, u) => s + BigInt(u.value), 0n), ...outputAge(set) });
        if (gap > 0) await sleep(gap);
      }
      const total = found.reduce((s, x) => s + x.value, 0n); if (found.length && (!best || total > best.total)) best = { found, total };
    }
  } catch (e) { return { error: oneLineErr(e) }; }
  const r = { truncated, capped, unknown, lo, top, maxLocal }; return best ? { found: best.found, total: best.total, ...r } : { found: [], total: 0n, ...r };
}
/** Writes the record that lets Continue run a lost transfer again, unless one already exists for this address (never two records, never an overwrite). The wallet is created later, by the machine, at `birthday`.
 *  A hop at SHIELD that goes on with the ZEC found in `account` (recipient required, a valid address). Return needs no record at all: it works from the keys (1136 F-4).
 *  1133 M-2: the check and the write are one step: under ctx.lock(fn) when given (the app's hop lock; it returns undefined when another tab holds it), and the write is store.add (fails on an existing key).
 *  -> { key, created, reason? } (created false: a record exists for this n, or a NEWER one does and findHop would hide this one; a record below n is harmless: findHop takes the new, higher key) */
export async function adoptLostHop(ctx, { n, account = 0, birthday = null, zats = 0n, recipient = null, chain, dest, now = Date.now(), asset }) {
  if (!isAddr(recipient)) throw new Error("enter a valid recipient address");
  const st = newState({ stealth: ctx.stealth, chain, dest, recipient, amount: 0n, n, mode: DEFAULT_MODE, now, asset, feeBps: null });      // a rebuilt record never asks for a fee
  const key = recKey(ctx.stealth, n, st.deriv);      // asset: the payout coin of the rebuilt hop (a lost record cannot say; the caller derives it from the payment)
  Object.assign(st, { rebuilt: true, zecFound: zats.toString(), stepAt: now, relayed: true });
  if (Number.isInteger(birthday)) st.birthday = Math.max(ZC.orchardActivation, birthday); Object.assign(st, { step: "SHIELD", attempt: account, tSeenHeight: null });
  const step = async () => {
    const have = await findHop(ctx.store, ctx.stealth, chain && chain.key), hn = have && Number(have.key.split("#")[1]); if (have && hn >= n) return { key: have.key, created: false, reason: hn === n ? "exists" : "newer" };      // 1136 F-1: only a record at n or above blocks
    if (typeof ctx.store.add === "function") { try { await ctx.store.add(key, { st, db: null }); } catch (e) { if (e && e.code === "EXISTS") return { key, created: false, reason: "exists" }; throw e; } }
    else await ctx.store.put(key, { st, db: null });
    return { key, created: true };
  };
  const r = ctx.lock ? await ctx.lock(step) : await step(); if (r === undefined) throw new Error("this payment is being handled in another tab; try again in a minute");
  return r;
}

/** Funds left in the hop wallet: per account t-address and balances. Works from the saved wallet, or from the keys alone (fallback birthday from the payment's block time). */
export async function hopSummary(ctx, rec = null) {
  const Zj = ctx.Zjs || await ctx.loadZjs(), mn = await mnemonicFor(ctx.priv, ctx.words, rec ? rec.st.n || 0 : ctx.n || 0, rec ? derivOf(rec.st) : ctx.deriv), w = new Zj.WebWallet(ZC.network, ZC.lightwalletd, 1, 1, rec && rec.db || null);
  let ids = rec && rec.st.accts;
  if (!ids) { const bd = rec && rec.st.birthday != null ? rec.st.birthday : Number.isFinite(ctx.blockTimeSec) ? birthdayFromTime(ctx.blockTimeSec, Number(await withTimeout(w.get_latest_block(), 20000, "Zcash tip query"))) : ZC.orchardActivation; ids = []; for (let i = 0; i < (rec ? rec.st.nAccts || MAX_OUT + 1 : ctx.nAccts || MAX_OUT + 1); i++) ids.push(await withTimeout(w.create_account("hop" + i, mn, i, bd), 60000, "Zcash account setup")); }
  await withTimeout(w.sync(), 15 * 60_000, "Zcash wallet sync"); const s = await withTimeout(w.get_wallet_summary(), 30000, "wallet summary");
  return Promise.all(ids.map(async (id, i) => { const e = (s.account_balances.find(x => x[0] === id) || [0, {}])[1]; return { account: i, t: await withTimeout(w.get_current_address_transparent(id), 20000, "Zcash address query"), transparent: BigInt(e.unshielded_balance || 0), orchard: BigInt(e.orchard_balance || 0) + BigInt(e.ironwood_balance || 0) }; }));
}
