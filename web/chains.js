/* Per-chain configuration. The ONLY place chain-specific values live (ids, token, explorer, contracts).
   Selection: ?chain=rh in the URL, else the chain named in a st:<chain>: link (?to=), else DEFAULT_CHAIN.
   Meta-address prefix is st:<key>: (v1) or st2:<key>: (v2, with the post-quantum ML-KEM key, web/stealth-pq.js).
   pq: true only once `stealthPay` points at a StealthPay v4 (accepts the PQ_SCHEME_ID blob). While false, a v2 link is paid
   with the classic scheme 1 (its spend/view keys are the same), with a note to the payer; v2 links are still shown.
   Turning a chain on = set its stealthPay to the v4 address AND pq: true here, and STEALTHPAY=<v4>,<old> in its server env.
   stealthPayV5: EMPTY until StealthPay v5 (src/StealthPayV5.sol, docs/stealthpay-v5.md) is deployed. When set, it is the pay contract of this page
   (payContractOf) and stealthPay stays the previous one; set it together with server/chains.json "stealthpay_v5" (relayer + indexer), never alone:
   the payment nonce binds the contract address, so the page and the relayer must name the same one. */
export const DEFAULT_CHAIN = "rh";
export const CHAINS = {
  base: {
    key: "base", name: "Base", chainId: 8453, chainHex: "0x2105",
    native: { symbol: "ETH", name: "Ether", decimals: 18 },
    token: { symbol: "USDC", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6, domainName: "USD Coin", domainVersion: "2" },
    explorer: "https://basescan.org", explorerName: "Basescan",
    stealthPay: "0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf",   // v4 (quantum-private scheme 0x4C5051 = 5001297), Base block 67193026, Sourcify exact match. v3 0xC07f54984AbDa1EF76DaB6F602270B76a04E916d (block 53408013) and v2 0xc1b372731c1ee68ee89f212a05cb8ac9a7929f76: their payments are still scanned and withdrawn (neither depends on this address)
    pq: true,                                            // StealthPay v4: v2 links are paid quantum-private
    stealthPayV5: "0xB26ADed92197dF57A435cF1122e26E2317719D41",      // StealthPay v5 on Base, deployed 2026-12-09 block 68193833 (ops/deploy_v5_base.md)
    rpc: "https://mainnet.base.org",
    block_ms: 2000,                                      // block time in ms (the measured value of server/chains.json): zec-hop.js treats an RPC tip more than 60 s of blocks behind the indexer head as lagging (audit 1182 L-3)
    rpcs: ["https://mainnet.base.org", "https://base-rpc.publicnode.com"],   // read fail-over order (zec-hop.js rpcCall); rpc stays the primary for everything else
    api: "/stealth-api/base",                            // nginx: /stealth-api/base/ -> Base v3 indexer :3893 / relayer :3894 (server/deploy/stealth-base.conf). The prod web copy keeps "/stealth-api" (v2, :3873/:3874)
    privateWithdraw: true,                               // withdraw through NEAR Intents 1Click (web/private-withdraw.js)
    oneClick: { assetId: "nep141:base-0x833589fcd6edb6e08f4c7c32d4f71b54bda02913.omft.near" },
  },
  rh: {
    key: "rh", name: "Robinhood Chain", chainId: 4663, chainHex: "0x1237",
    native: { symbol: "ETH", name: "Ether", decimals: 18 },
    token: { symbol: "USDG", address: "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168", decimals: 6, domainName: "Global Dollar", domainVersion: "1" },
    explorer: "https://robinhoodchain.blockscout.com", explorerName: "Blockscout",
    stealthPay: "0x6f488f9036519b9eb0f3db98b76c2c1b02b08ac7",   // v3, deployed 2026-10-29, Sourcify exact match
    pq: false,                                           // set true together with stealthPay = the v4 address (v3 refuses the PQ blob)
    stealthPayV5: "",                                    // StealthPay v5: empty until deployed (v5 accepts the PQ blob too)
    rpc: "https://rpc.mainnet.chain.robinhood.com",
    block_ms: 104,                                       // measured (server/chains.json), see base
    rpcs: ["https://rpc.mainnet.chain.robinhood.com"],
    api: "/stealth-api/rh",                              // nginx: /stealth-api/rh/ -> RH indexer :3883 / relayer :3884
    privateWithdraw: true,
    oneClick: { assetId: "nep141:hood-0x5fc5360d0400a0fd4f2af552add042d716f1d168.omft.near" },
    eth: { assetId: "nep141:hood.omft.near" },           // native ETH next to USDG (pay, standard and private withdraw): only where this is set. 1Click: GET /v0/tokens -> nep141:hood.omft.near, 18 decimals
  },
};
/** Zcash leg of the private withdraw (web/zec-hop.js). lightwalletd = gRPC-web proxy; change this ONE value to switch to our own proxy. */
export const zcash = { lightwalletd: "https://zcash-mainnet.chainsafe.dev", network: "main", assetId: "nep141:zec.omft.near", decimals: 8, minIn: 132000n, orchardActivation: 1687104 };
/** Private-withdraw service fee, paid through 1Click `appFees` (basis points of the swap input) on the FIRST leg of a private withdraw only: Private fast = fastBps, Maximum = maxBps (Standard is free; the OUT leg and the ZEC return never carry it).
 *  OFF while appFeeRecipient is empty. appFeeRecipient is the NEAR account that receives the fee (never invented here: empty until the owner names one) - PUT THE ACCOUNT NAME BETWEEN THE QUOTES BELOW. */
export const privateFee = { fastBps: 20, maxBps: 30, appFeeRecipient: "loop_hole.near" };
/** The `appFees` array for a first-leg quote request of a route ("fast" | "max"), or null when the fee is off (the request then stays exactly as it was). An old-shape cfg { appFeeBps, appFeeRecipient } still works without a route. */
export function appFeesOf(cfg = privateFee, route) {
  const bps = !cfg ? 0 : route === "fast" ? cfg.fastBps ?? cfg.appFeeBps : route === "max" ? cfg.maxBps ?? cfg.appFeeBps : route === undefined ? cfg.appFeeBps : 0, to = String((cfg && cfg.appFeeRecipient) || "").trim();
  if (!bps || !to) return null;
  if (!Number.isInteger(bps) || bps < 1 || bps > 1000) throw new Error("bad appFeeBps (1..1000)");
  if (!/^[a-z0-9._-]{2,64}$/.test(to)) throw new Error("bad appFeeRecipient (a NEAR account)");
  return [{ recipient: to, fee: bps }];
}
/** The one short line that names the fee, for a bps value (20 -> "Loophole fee 0.2%"). */
export const feeLine = bps => "Loophole fee " + bps / 100 + "%";
/** audit 1295 M-2 / 1296 M-2, L-15: receive-page wording for a chain (label, note, and the "Older short link (v1)" paragraph). The "quantum-private" label and sentence only where the chain's StealthPay pays a v2 link
 *  with the PQ scheme (pq: true); elsewhere the page says the chain still uses the classic scheme. Limits stated as in audit 1295 H-1. */
export function pqReceiveText(chain) {
  const name = (chain && chain.name) || "this chain";
  if (chain && chain.pq) return { label: "meta-address · quantum-private",
    note: "Quantum-private: payments made to this link with the quantum-private scheme (marked so in your payments list) can't be linked to you by someone who starts from this link and the announcements, even with a future quantum computer. Limits: payments sent to the same keys with the classic scheme (an older v1 link, another chain) are not covered; someone who later breaks your wallet's own key, or gets this key-request signature from you today, can re-create these keys and see these payments; payments that carry the old view tag (made before our view-tag update, or later from an outdated page) give a quantum attacker, once withdrawn, a 1-in-256 test of whether they belong to a given link; the funds stay under ordinary ECDSA keys.",
    v1note: "Still works and reaches the same keys, but is paid with the classic scheme, without the quantum-private layer. Links you shared before keep working." };
  return { label: "meta-address · classic scheme on " + name,
    note: name + " still uses the classic stealth scheme: payments to this link cannot be tied to you today by someone who starts from the link and the chain, but are not protected against a future quantum computer. New payments to the same link get the quantum-private layer once " + name + " is upgraded; payments already received stay classic.",
    v1note: "Still works and reaches the same keys. On " + name + " both links use the classic scheme. Links you shared before keep working." };   // audit 1296 L-15
}
/** audit 1295 M-2: payer-side note for a link of `version` (1 | 2) on `chain`: "" when nothing to say. */
export function pqPayNote(version, chain) {
  const name = (chain && chain.name) || "this chain";
  if (version === 2 && !(chain && chain.pq)) return "Sent with the classic scheme, without the quantum-private layer: it is not enabled on " + name + " yet.";
  if (version === 1 && chain && chain.pq) return "Tip: this was an older link; a new link from the receiver makes payments quantum-private.";
  return "";
}
/** docs/pq-seed-v3.md section 6: an st3 link is paid only with the PQ scheme; on a pq: false chain it is refused before any signature. "" = payable. */
export function st3Refusal(version, chain) {
  return version === 3 && !(chain && chain.pq) ? "This link needs quantum-private payments, which are not enabled on " + ((chain && chain.name) || "this chain") + " yet. Nothing was signed." : "";
}
/** docs/pq-seed-v3.md section 7 (mode 3a, privacy phrase, no local copy). Only for chains with pq: true. Never "fully quantum secure". */
export function st3ReceiveText(chain) {
  if (!(chain && chain.pq)) return null;
  return { label: "meta-address · quantum-private (st3)",
    note: "Quantum-private: payments made to this link with the quantum-private scheme (marked so in your list) can't be linked to you by someone who starts from your link, the chain or your wallet's public key, even with a future quantum computer, as long as your privacy phrase stays secret. Payments to your older links are not covered. Funds stay under ordinary ECDSA keys.",
    older: "Payments to your older link can be seen by someone who breaks your wallet's key.",
    lose: "If you lose this phrase, payments to this link cannot be found or spent by anyone, including you. There is no recovery." };
}
/** docs/pq-seed-v3.md section 6 / audit 1296 L-13, 1298 L-16: the label of a found payment by the key set that matched it. kset: "st3" | "st2" | "legacy". */
export function pqRowLabel(kset, pq, oldTag) {
  if (!pq) return kset === "st3" ? "classic" : "";
  const base = kset === "st3" ? "quantum-private" : "quantum-private (older link: limited protection)";
  return oldTag ? base + " · old view tag: limited" : base;
}
/** audit 1296 L-8: the scheme a link of `version` will be paid with on `chain`, shown BEFORE the signature (under the "to" field, in the
 *  confirmation text and in the hint at the wallet prompt), not only after payment. */
export function pqSchemeNote(version, chain) {
  const name = (chain && chain.name) || "this chain";
  if (version === 3 && chain && chain.pq) return "Quantum-private payment (hybrid scheme, st3 link): it protects who got paid, against someone who starts from the link, the chain or the receiver's wallet key, as long as the receiver's privacy phrase stays secret; the funds stay under ordinary ECDSA keys.";
  if (version === 3) return "This link needs quantum-private payments, which are not enabled on " + name + " yet. Nothing can be sent to it here.";
  if (version === 2 && chain && chain.pq) return "Quantum-private payment (hybrid scheme, older st2 link: limited protection, someone who later breaks the receiver's wallet key can find it): it protects who got paid against someone who starts from the link and the chain; the funds stay under ordinary ECDSA keys.";
  if (version === 2 && chain && chain.pq) return "Quantum-private payment (hybrid scheme): it protects who got paid against someone who starts from the link and the chain; the funds stay under ordinary ECDSA keys.";
  if (version === 2) return "Classic scheme: quantum-private payments are not enabled on " + name + " yet.";
  if (chain && chain.pq) return "Classic scheme: this is an older (v1) link, paid without the quantum-private layer. Ask the receiver for a new link to pay quantum-private.";
  return "Classic scheme.";
}
/** audit 1302 M-3: the st3 fingerprint is the payer's only defence against a link swapped on the way (docs/pq-seed-v3.md section 4): it is shown under the
 *  "to" field and in the confirmation, always for the link that is actually paid. "" when there is none (st2 / v1 links carry no fingerprint). */
/** audit 1304 M-1: the receiver's link a page URL carries (#to= first, then the old ?to=), or "". */
export function urlToOf(search, hash) {
  return new URLSearchParams(String(hash || "").replace(/^#/, "")).get("to") || new URLSearchParams(String(search || "")).get("to") || "";
}
/** audit 1304 L-9: the fingerprint line under the "to" field; on a chain with quantum-private links a link WITHOUT a fingerprint is itself the warning. */
export function fpLineOf(fp, chain) {
  return fp ? st3FpText(fp) : chain && chain.pq ? "This link has no fingerprint. If the receiver gave you one, this is not their link: do not pay." : "";
}
export function st3FpText(fp) {
  return fp ? "Receiver's link fingerprint: " + fp + ". Compare all 20 characters with the receiver over another channel (a call, a chat you trust) before you pay: a link swapped on the way has another fingerprint." : "";
}
/** audit 1302 M-4: the label, note and "older links" text of the receive box. `active` = the st3 set shown as THE link, or null: then the box holds the
 *  st2 link and NEVER keeps the st3 label, the st3 claim or a fingerprint of an earlier account. */
export function receiveBoxText(chain, active) {
  const t3 = st3ReceiveText(chain);
  if (active && t3) return { label: t3.label, note: t3.note + " Fingerprint: " + active.fp + " (compare it with the payer over another channel).", older: t3.older };
  const t = pqReceiveText(chain); return { label: t.label, note: t.note, older: "" };
}
/** audit 1302 L-11 / L-16: the receiver's link inside what the user pasted. A pay link (http/https) is unwrapped only when it is this page's own site and folder
 *  (#to= first, then the older ?to=); a bare st:/st2:/st3: link is returned as it is and must pass its own parser (never unwrapped: "st3:..?to=st3:.." is refused there).
 *  `here` = this page's URL (location.href). Throws on a pay link of another site or one without a receiver link. */
export function linkFromInput(s, here) {
  s = String(s || "").trim();
  if (!/^https?:\/\//i.test(s)) return s;
  let u; try { u = new URL(s); } catch { throw new Error("That is not a valid link."); }
  if (here) { const h = new URL(here), dir = p => p.replace(/[^/]*$/, "");
    if (u.origin !== h.origin || dir(u.pathname) !== dir(h.pathname)) throw new Error("That pay link belongs to another site (" + u.origin + "). Paste the receiver's st2:/st3: link itself, or open their pay link directly."); }
  const to = new URLSearchParams(u.hash.replace(/^#/, "")).get("to") || u.searchParams.get("to");
  if (!to) throw new Error("That page link carries no receiver link.");
  return to.trim();
}
/** audit 1302 L-16: the receiver's link of a pay link travels in the fragment (#to=), which the browser never sends to the web server. */
export function payLinkOf(base, chainKey, defaultKey, link) {
  return base + "app.html" + (chainKey === defaultKey ? "" : "?chain=" + chainKey) + "#to=" + link;
}
/** The contract this page pays through: StealthPay v5 when chain.stealthPayV5 is set (a valid address), else chain.stealthPay. -> { address, v5 } */
export function payContractOf(chain) {
  const v5 = String((chain && chain.stealthPayV5) || "").trim();
  if (v5 && !/^0x[0-9a-fA-F]{40}$/.test(v5)) throw new Error("bad stealthPayV5 address in chains.js");
  return v5 ? { address: v5, v5: true } : { address: (chain && chain.stealthPay) || null, v5: false };
}
/** audit 1298 I-7: own keys only ("constructor" or "__proto__" is not a chain). */
const chainByKey = k => typeof k === "string" && Object.prototype.hasOwnProperty.call(CHAINS, k) ? CHAINS[k] : null;
/** audit 1296 L-9: the chain key of a prefixed link (st:, st2:, st3:) that this page does not know, else null. Such a link is refused, never paid on the page's own chain. */
export function unknownChainOfMeta(s) {
  const m = String(s).trim().match(/^st[23]?:([a-z0-9]+):/);
  return m && !chainByKey(m[1]) ? m[1] : null;
}
/** Chain a meta-address was made for (st:<key>:0x..., st2:<key>:... or st3:<key>:...), or null if it has no prefix / unknown prefix. */
export function chainOfMeta(s) {
  const m = String(s).trim().match(/^st[23]?:([a-z0-9]+):/);
  return m ? chainByKey(m[1]) : null;
}
export function pickChain(search, hash = "") {
  if (search === undefined) { search = typeof location !== "undefined" ? location.search : ""; hash = typeof location !== "undefined" ? location.hash : ""; }      // no argument = this page's own URL (query and fragment)
  const q = new URLSearchParams(search), h = new URLSearchParams(String(hash || "").replace(/^#/, ""));      // audit 1302 L-16: the link may be in the fragment
  return chainByKey(q.get("chain")) || chainOfMeta(h.get("to") || q.get("to") || "") || CHAINS[DEFAULT_CHAIN];
}
/** wallet_addEthereumChain parameters. */
export const addChainParams = c => ({ chainId: c.chainHex, chainName: c.name, nativeCurrency: { name: c.native.name, symbol: c.native.symbol, decimals: c.native.decimals }, rpcUrls: [...new Set([c.rpc, ...(c.rpcs || [])])], blockExplorerUrls: [c.explorer] });

/** The asset a send moves: "ETH" = the chain's native coin (only where chain.eth is set), anything else = the chain stablecoin. A record saved before ETH existed has no asset field and so means the stablecoin.
 *  -> { key: "TOKEN"|"ETH", symbol, decimals, assetId (1Click), native } */
export function assetOf(chain, asset) {
  if (asset === "ETH") { if (!chain || !chain.eth) throw new Error("ETH is not available on " + ((chain && chain.name) || "this chain")); return { key: "ETH", symbol: chain.native.symbol, decimals: chain.native.decimals, assetId: chain.eth.assetId, native: true }; }
  const t = chain.token || {}; return { key: "TOKEN", symbol: t.symbol, decimals: t.decimals, assetId: chain.oneClick && chain.oneClick.assetId, native: false };
}
/** "ETH" for a saved record / state that moves the native coin, else "TOKEN". */
export const assetKey = rec => rec && rec.asset === "ETH" ? "ETH" : "TOKEN";
/** Exact text of a token amount (BigInt, no float): cut (never rounded up) to `digits` places, trailing zeros trimmed down to `min` places; "<0.000001" for a non-zero amount below the last place. */
export function fmtUnits(v, dec, digits = 6, min = 2) {
  const b = BigInt(v), neg = b < 0n, a = neg ? -b : b, u = 10n ** BigInt(dec), whole = a / u; let frac = (a % u).toString().padStart(dec, "0").slice(0, digits);
  if (a > 0n && whole === 0n && /^0*$/.test(frac)) return "<0." + "0".repeat(Math.max(0, digits - 1)) + "1";
  frac = frac.replace(/0+$/, "").padEnd(min, "0"); return (neg ? "-" : "") + whole + (frac ? "." + frac : "");
}
