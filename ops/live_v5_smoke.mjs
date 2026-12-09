// Live smoke test of StealthPay v5 on Base with an st3 (quantum-private) link: one gasless payment through the relayer,
// found and decrypted through the indexer, then a gasless withdrawal. Adapted from the 07.12 v4 live test.
// Prints addresses, fingerprints and tx hashes only, never a key.
//
//   KEY_FILE=~/.stealth/deployer.base.env V5=0x... [WITHDRAW_TO=0x...] node ops/live_v5_smoke.mjs
//
// Env:
//   KEY_FILE     file with DEPLOYER_KEY=<payer key> (read here, never printed); the payer needs GET + pay_fee USDC, no ETH
//   V5           the StealthPay v5 address (must equal the relayer's stealthpay)
//   GET          receiver amount in USDC units (default 100000 = 0.10 USDC; the relayer's /known needs >= 0.10)
//   WITHDRAW_TO  where the receiver withdraws to (default: the payer address)
//   RPC          default https://mainnet.base.org; API default https://app.deepyield.ai/stealth-api/base (indexer and relayer)
//   RELAY_API    default = API; CHAIN_ID default 8453 (a local fork test sets these)
import fs from "fs";
import path from "path";
import crypto from "crypto";
import { createRequire } from "module";
import { fileURLToPath } from "url";
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(path.join(ROOT, "server", "package.json"));
const { createPublicClient, http, parseAbi, getAddress } = require("viem");
const { privateKeyToAccount } = require("viem/accounts");
const W = p => import(path.join(ROOT, "web", p));
const sc = await W("stealth-crypto.js"), pq = await W("stealth-pq.js"), pa = await W("pay-auth.js"), { CHAINS } = await W("chains.js");

const E = process.env, log = (...a) => console.log(...a);
const RPC = E.RPC || "https://mainnet.base.org", API = E.API || "https://app.deepyield.ai/stealth-api/base", RELAY_API = E.RELAY_API || API;
const CHAIN_ID = Number(E.CHAIN_ID || 8453), GET = BigInt(E.GET || "100000"), V5 = getAddress(E.V5 || "");
const keyLine = fs.readFileSync(E.KEY_FILE.replace(/^~/, process.env.HOME), "utf8").split(/\r?\n/).find(l => /^DEPLOYER_KEY=/.test(l));
if (!keyLine) throw new Error("KEY_FILE has no DEPLOYER_KEY line");
const PK = keyLine.slice("DEPLOYER_KEY=".length).replace(/["'\s]/g, "");
const payer = privateKeyToAccount(PK.startsWith("0x") ? PK : "0x" + PK);
const TOK = CHAINS.base.token, USDC = getAddress(TOK.address);
const chain = { id: CHAIN_ID, name: "base", nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [RPC] } } };
const pub = createPublicClient({ chain, transport: http(RPC) });
const erc = parseAbi(["function balanceOf(address) view returns (uint256)", "function authorizationState(address,bytes32) view returns (bool)"]);
const bal = a => pub.readContract({ address: USDC, abi: erc, functionName: "balanceOf", args: [a] });
const J = async u => { const r = await fetch(u, { cache: "no-store" }); const d = await r.json().catch(() => ({})); if (!r.ok || d.error) throw new Error(u.replace(/\?.*/, "") + " -> " + r.status + " " + (d.error || "")); return d; };
const POST = async (u, b) => { const r = await fetch(u, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(b) }); return { status: r.status, ...(await r.json().catch(() => ({}))) }; };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const hex = b => "0x" + Buffer.from(b).toString("hex");

// 0. relayer and contract
const st = await J(RELAY_API + "/relay/stats");
log("0 relayer", st.relayer, "stealthpay", st.stealthpay, "version", st.stealthpay_version, "pay_enabled", st.pay_enabled, "pay_fee", st.pay_fee);
if (getAddress(st.stealthpay) !== V5 || st.stealthpay_version !== 5 || !st.pay_enabled) throw new Error("the relayer does not serve v5 " + V5 + " with payments enabled");
const fee = pa.payFeeFor(GET + BigInt(st.pay_fee), BigInt(st.pay_fee), Number(st.pay_fee_bps || 0)), RAW = GET + fee;
const pb = await bal(payer.address);
log("0 payer", payer.address, "USDC", pb.toString(), "needs", RAW.toString());
if (pb < RAW) throw new Error("the payer holds less than " + RAW + " USDC units");

// 1. receiver: st3 keys (fresh secret, the payer's own wallet signature as rs, like the page) and link
const sig = sc.signKeyRequestWith(sc.unhex(PK.startsWith("0x") ? PK : "0x" + PK), payer.address);
const rs = pq.canonicalRS(sig), m = await pq.newSt3SecretSafe();
// keep the receiver secret (never printed) so the payment stays withdrawable if a later step fails
{ const dir = path.join(process.env.HOME, ".stealth", "smoke"); fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const f = path.join(dir, "st3-" + Date.now() + ".json"); fs.writeFileSync(f, JSON.stringify({ m: Buffer.from(m).toString("hex"), account: payer.address }), { mode: 0o600 }); log("1 receiver secret saved to", f); }
const keys = pq.st3KeysFrom(m, rs, payer.address), link = pq.metaAddressV3(keys, "base"), parsed = pq.parseAnyMeta(link);
log("1 st3 link", link.slice(0, 20) + "…", "fingerprint", parsed.fp);
if (parsed.fp !== keys.fp) throw new Error("fingerprint mismatch");

// 2. payer: gasless payment (one ReceiveWithAuthorization signature) through the relayer
const MEMO = "Loophole v5 live smoke " + new Date().toISOString().slice(0, 16);
const d = pq.deriveForPaymentPQ(parsed, { memo: MEMO });
const nonce = pa.paymentNonce({ chainId: CHAIN_ID, stealthPay: V5, token: USDC, stealth: d.stealth, eph: d.eph, viewTag: d.viewTag, fee, feeRecipient: st.relayer });
const validBefore = Math.floor(Date.now() / 1000) + 900;
const td = JSON.parse(pa.receiveTypedData({ token: TOK, chainId: CHAIN_ID, from: payer.address, stealthPay: V5, amount: RAW, validAfter: 0, validBefore, nonce }));
const ps = pa.splitSig(await payer.signTypedData({ domain: { ...td.domain, chainId: CHAIN_ID }, types: { ReceiveWithAuthorization: td.types.ReceiveWithAuthorization }, primaryType: "ReceiveWithAuthorization",
  message: { ...td.message, value: RAW, validAfter: 0n, validBefore: BigInt(validBefore) } }));
const pr = await POST(RELAY_API + "/relay/pay", { token: USDC, amount: RAW.toString(), stealth: d.stealth, eph: d.eph, viewTag: d.viewTag, fee: fee.toString(), feeRecipient: st.relayer,
  auth: { from: payer.address, validAfter: "0", validBefore: String(validBefore), v: ps.v, r: ps.r, s: ps.s } });
log("2 pay", d.stealth, "->", pr.status, pr.hash || pr.error);
if (!pr.hash) throw new Error("the relayer did not send the payment");
const r1 = await pub.waitForTransactionReceipt({ hash: pr.hash, timeout: 180000 });
log("2 pay tx", pr.hash, r1.status, "block", r1.blockNumber, "gas", r1.gasUsed);
if (r1.status !== "success") throw new Error("the payment reverted");
const got = await pub.readContract({ address: USDC, abi: erc, functionName: "balanceOf", args: [d.stealth], blockNumber: r1.blockNumber });   // at the receipt block (a load-balanced RPC can lag)
log("2 stealth balance", got.toString(), got === RAW - fee ? "(= amount - fee)" : "(MISMATCH)");
if (got !== RAW - fee) throw new Error("the one-time address did not receive amount - fee");

// 3. receiver: find it through the indexer, decrypt the note, check payer / verified / known
let row = null;
for (let i = 0; i < 60 && !row; i++) {
  try { const h = await J(API + "/head"); const j = await J(API + "/announcements?since=" + Math.max(0, (h.count || 0) - 200) + "&limit=500"); row = (j.rows || []).find(x => x.tx && x.tx.toLowerCase() === pr.hash.toLowerCase()); } catch {}
  if (!row) await sleep(5000);
}
if (!row) throw new Error("the indexer did not return the payment");
const found = pq.checkAny(keys, row.eph, row.meta && row.meta.length >= 4 ? "0x" + row.meta.slice(2, 4) : null, sc.checkAnnouncement);
log("3 indexer row scheme", row.scheme, "verified", row.verified, "payer", row.payer, row.payer === payer.address.toLowerCase() ? "(= payer)" : "(MISMATCH)");
if (!found || found.stealth.toLowerCase() !== d.stealth.toLowerCase()) throw new Error("the receiver could not find the payment");
log("3 found", found.stealth, "note", JSON.stringify(found.memo), found.memo === MEMO ? "(matches)" : "(MISMATCH)");
let kn = false; for (let i = 0; i < 60 && !kn; i++) { try { kn = (await J(API + "/known?addr=" + d.stealth)).known === true; } catch {} if (!kn) await sleep(5000); }
log("3 known", kn);
if (!kn) throw new Error("/known stayed false");

// 4. receiver: gasless withdrawal (TransferWithAuthorization signed by the one-time key) through the relayer
const to = getAddress(E.WITHDRAW_TO || payer.address), sacc = privateKeyToAccount(typeof found.stealthPriv === "string" ? found.stealthPriv : hex(found.stealthPriv));
if (sacc.address.toLowerCase() !== d.stealth.toLowerCase()) throw new Error("stealth key mismatch");
const wvb = BigInt(Math.floor(Date.now() / 1000) + 3600), wn = hex(crypto.randomBytes(32));
const ws = pa.splitSig(await sacc.signTypedData({ domain: { name: TOK.domainName, version: TOK.domainVersion, chainId: CHAIN_ID, verifyingContract: USDC },
  types: { TransferWithAuthorization: [{ name: "from", type: "address" }, { name: "to", type: "address" }, { name: "value", type: "uint256" }, { name: "validAfter", type: "uint256" }, { name: "validBefore", type: "uint256" }, { name: "nonce", type: "bytes32" }] },
  primaryType: "TransferWithAuthorization", message: { from: sacc.address, to, value: got, validAfter: 0n, validBefore: wvb, nonce: wn } }));
const wr = await POST(RELAY_API + "/relay", { from: sacc.address, to, value: got.toString(), validAfter: "0", validBefore: wvb.toString(), nonce: wn, v: ws.v, r: ws.r, s: ws.s });
log("4 withdraw ->", wr.status, wr.hash || wr.error);
if (!wr.hash) throw new Error("the relayer did not send the withdrawal");
const r2 = await pub.waitForTransactionReceipt({ hash: wr.hash, timeout: 180000 });
log("4 withdraw tx", wr.hash, r2.status, "stealth left", (await bal(d.stealth)).toString(), "to", to);
if (r2.status !== "success") throw new Error("the withdrawal reverted");
log("RESULT PASS");
