/* E2E for StealthPay v5 (docs/stealthpay-v5.md) on an anvil FORK of Robinhood Chain. Run: node test_v5_e2e.mjs   (needs anvil, python3, `forge build`
   first for out/StealthPayV5.sol; network only to the public RH RPC for the fork). Nothing is sent to the live chain.
   Deploys StealthPay v5 (and a v4 as a wrong-config decoy) on the fork, runs the REAL relayer.mjs with STEALTHPAY_V5 set (STEALTHPAY keeps the
   deployed v3 as the previous contract, as in prod) and the REAL stealth_indexer.py, then:
     1. a third party dusts the pending one-time address first (payETH 1 wei with the copied PQ blob) -> the relayed gasless payment still goes through;
     2. the same payer signing again for the same address is refused by the relayer before gas (usedBy(stealth, payer));
     3. a relayer whose STEALTHPAY_V5 points at a non-v5 contract refuses payments (VERSION() check) before gas;
     4. the indexer stores both announcements of the address with their payers; the web scan fold keeps one row and lists the other. */
import { spawn } from "child_process"; import fs from "fs"; import os from "os"; import path from "path"; import net from "net"; import { fileURLToPath } from "url";
import { createPublicClient, createWalletClient, http, parseAbi, toHex, getAddress } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { paymentNonce, receiveTypedData, splitSig, usedByCall } from "../web/pay-auth.js";
import { secpUtils } from "../web/stealth-crypto.js";
import { CHAINS } from "../web/chains.js";
import { kemKeysFromRS, metaAddressV2, parseAnyMeta, deriveForPaymentPQ, checkAnnouncementPQ, PQ_SCHEME_ID } from "../web/stealth-pq.js";
import { foldRow } from "../web/chain-read.js";
import crypto from "crypto";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const freePort = () => new Promise(r => { const s = net.createServer(); s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => r(p)); }); });
const [APORT, RPORT, R2PORT, IPORT, R3PORT, R4PORT] = [await freePort(), await freePort(), await freePort(), await freePort(), await freePort(), await freePort()];
const RPC = "http://127.0.0.1:" + APORT, RELAY = "http://127.0.0.1:" + RPORT, RELAY2 = "http://127.0.0.1:" + R2PORT, RELAY3 = "http://127.0.0.1:" + R3PORT;
const TOKEN = CHAINS.rh.token.address, HOLDER = "0x0000000000000000000000000000000000000001", ANNOUNCER = "0x55649E01B5Df198D18D95b5cc5051630cfD45564";
const V3 = getAddress(CHAINS.rh.stealthPay);
const ANVIL0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const FUND = 5_000_000n, FEE = 50000n, AMOUNT = 2_000_000n;
const sleep = ms => new Promise(r => setTimeout(r, ms));
let fails = 0, n = 0; const ok = (name, pass, extra = "") => { n++; console.log((pass ? "PASS " : "FAIL ") + name + (extra && !pass ? "  " + extra : "")); if (!pass) fails++; };
const rpc = (m, p = []) => fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: m, params: p }) }).then(r => r.json()).then(j => { if (j.error) throw new Error(m + ": " + JSON.stringify(j.error)); return j.result; });
const procs = []; let tmp = null;
const done = code => { procs.forEach(p => { try { p.kill("SIGKILL"); } catch {} }); if (tmp) try { fs.rmSync(tmp, { recursive: true, force: true }); } catch {} process.exit(code); };
process.on("SIGINT", () => done(1));
const startRelayer = async (port, env) => {
  const rp = spawn("node", [path.join(HERE, "relayer.mjs")], { env: { ...process.env, STEALTH_ENV_ONLY: "1", STEALTH_CHAIN: "rh", STEALTH_RPC: RPC, STEALTH_RELAY_PORT: String(port), STEALTH_RELAY_PAY_FEE: String(FEE), STEALTH_RELAY_PAY_FEE_MIN: String(FEE), STEALTH_RELAY_GAS_BUDGET_WEI: "1000000000000000000", ...env }, stdio: ["ignore", "pipe", "inherit"] });
  procs.push(rp); await new Promise((r, j) => { rp.stdout.on("data", d => { if (String(d).includes("stealth relayer")) r(); }); rp.on("exit", c => j(new Error("relayer exited " + c))); });
};
try {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "stealth-v5-e2e-"));
  procs.push(spawn("anvil", ["--fork-url", process.env.RH_FORK || "https://rpc.mainnet.chain.robinhood.com", "--port", String(APORT), "--silent"], { stdio: "inherit" }));
  for (let i = 0; i < 60; i++) { try { await rpc("eth_chainId"); break; } catch { await sleep(500); } }
  const chain = { id: 4663, name: "rh-fork", nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [RPC] } } };
  const pub = createPublicClient({ chain, transport: http(RPC) });
  const deployer = createWalletClient({ account: privateKeyToAccount(ANVIL0), chain, transport: http(RPC) });
  const deploy = async f => { const art = JSON.parse(fs.readFileSync(path.join(HERE, "../out/" + f + ".sol/" + f + ".json"), "utf8")); const h = await deployer.deployContract({ abi: art.abi, bytecode: art.bytecode.object, args: [ANNOUNCER, TOKEN] }); return { abi: art.abi, address: getAddress((await pub.waitForTransactionReceipt({ hash: h })).contractAddress) }; };
  const v5 = await deploy("StealthPayV5"), v4 = await deploy("StealthPay"), SP = v5.address;
  ok("v5 deployed on the fork, VERSION() == 5", (await pub.readContract({ ...v5, functionName: "VERSION" })) === 5n);
  const erc = parseAbi(["function balanceOf(address) view returns (uint256)", "function approve(address,uint256) returns (bool)"]);
  const bal = a => pub.readContract({ address: TOKEN, abi: erc, functionName: "balanceOf", args: [a] });

  const rk = generatePrivateKey(), relayerAddr = privateKeyToAccount(rk).address;
  await rpc("anvil_setBalance", [relayerAddr, toHex(10n ** 18n)]);
  await startRelayer(RPORT, { STEALTHPAY: V3, STEALTHPAY_V5: SP, RELAYER_KEY: rk, STEALTH_RELAY_STATE: path.join(tmp, "st.json"), STEALTH_RELAY_LOG: path.join(tmp, "r.log") });
  const stats = await (await fetch(RELAY + "/stealth-api/relay/stats")).json();
  ok("relayer: v5 is the pay contract when STEALTHPAY_V5 is set (v3 stays as the previous one)", stats.stealthpay === SP && stats.stealthpay_version === 5, JSON.stringify(stats));

  const payerPk = generatePrivateKey(), payer = privateKeyToAccount(payerPk);
  await rpc("anvil_setBalance", [HOLDER, toHex(10n ** 18n)]); await rpc("anvil_impersonateAccount", [HOLDER]);
  await pub.waitForTransactionReceipt({ hash: await rpc("eth_sendTransaction", [{ from: HOLDER, to: TOKEN, data: "0xa9059cbb" + payer.address.slice(2).toLowerCase().padStart(64, "0") + FUND.toString(16).padStart(64, "0") }]) });

  // receiver (st2 keys; the contract does not care about the link version) and a pending PQ payment with a note
  const sk = secpUtils.utils.randomPrivateKey(), vk = secpUtils.utils.randomPrivateKey();
  const keys = { spendPriv: sk, viewPriv: vk, spendPub: secpUtils.getPublicKey(sk, true), viewPub: secpUtils.getPublicKey(vk, true), ...kemKeysFromRS(crypto.randomBytes(64)) };
  const d = deriveForPaymentPQ(parseAnyMeta(metaAddressV2(keys, "rh")), { memo: "invoice 7" });
  const validBefore = Math.floor(Date.now() / 1000) + 900;
  const sign = async (amount, fee, feeTo = relayerAddr, sp = SP) => {
    const nonce = paymentNonce({ chainId: 4663, stealthPay: sp, token: TOKEN, stealth: d.stealth, eph: d.eph, viewTag: d.viewTag, fee, feeRecipient: feeTo });
    const td = JSON.parse(receiveTypedData({ token: CHAINS.rh.token, chainId: 4663, from: payer.address, stealthPay: sp, amount, validAfter: 0, validBefore, nonce }));
    const sig = splitSig(await payer.signTypedData({ domain: { ...td.domain, chainId: 4663 }, types: { ReceiveWithAuthorization: td.types.ReceiveWithAuthorization }, primaryType: "ReceiveWithAuthorization", message: { ...td.message, value: amount, validAfter: 0n, validBefore: BigInt(validBefore) } }));
    return { token: TOKEN, amount: amount.toString(), stealth: d.stealth, eph: d.eph, viewTag: d.viewTag, fee: fee.toString(), feeRecipient: feeTo, auth: { from: payer.address, validAfter: "0", validBefore: String(validBefore), v: sig.v, r: sig.r, s: sig.s } };
  };
  const post = (url, b, ip) => fetch(url + "/stealth-api/relay/pay", { method: "POST", headers: { "content-type": "application/json", "x-forwarded-for": ip }, body: JSON.stringify(b) }).then(async r => ({ status: r.status, ...(await r.json()) }));
  const body1 = await sign(AMOUNT, FEE);

  // 1. the dust front-run (audit 1161 M-1 / 1295 M-1): a third party pays the pending address first, copying the blob (note included)
  const griefer = privateKeyToAccount(generatePrivateKey()); await rpc("anvil_setBalance", [griefer.address, toHex(10n ** 17n)]);
  const gW = createWalletClient({ account: griefer, chain, transport: http(RPC) });
  const gr = await pub.waitForTransactionReceipt({ hash: await gW.writeContract({ ...v5, functionName: "payETH", args: [d.stealth, d.eph, d.viewTag], value: 1n }) });
  ok("griefer's 1-wei payETH to the pending address is mined", gr.status === "success");
  ok("v4 semantics would now block: on v5 usedBy(stealth, griefer) is set, usedBy(stealth, payer) is not",
    BigInt(await rpc("eth_call", [{ to: SP, data: usedByCall(d.stealth, griefer.address) }, "latest"])) === 1n && BigInt(await rpc("eth_call", [{ to: SP, data: usedByCall(d.stealth, payer.address) }, "latest"])) === 0n);
  const r1 = await post(RELAY, body1, "9.9.9.1");
  ok("relayer accepts the real gasless payment after the dust", r1.status === 200 && /^0x[0-9a-f]{64}$/.test(r1.hash || ""), JSON.stringify(r1));
  const rc1 = r1.hash ? await pub.waitForTransactionReceipt({ hash: r1.hash }) : null;
  ok("real payment mined: stealth got amount - fee, relayer got fee", rc1 && rc1.status === "success" && (await bal(d.stealth)) === AMOUNT - FEE && (await bal(relayerAddr)) === FEE);

  // 2. same payer, same address, another signature: refused before any gas
  const nonce0 = await pub.getTransactionCount({ address: relayerAddr });
  const r2 = await post(RELAY, await sign(AMOUNT / 2n, FEE + 1n), "9.9.9.2");      // another fee -> another payment nonce (a new authorization)
  ok("same payer again for the same address: refused before gas (usedBy)", r2.status === 400 && /^stealth address already used: this wallet has already paid this one-time address/.test(r2.error || "") && (await pub.getTransactionCount({ address: relayerAddr })) === nonce0, JSON.stringify(r2));

  // 3. a relayer configured with a non-v5 address as STEALTHPAY_V5 pauses payments
  const rk2 = generatePrivateKey(); await rpc("anvil_setBalance", [privateKeyToAccount(rk2).address, toHex(10n ** 18n)]);
  await startRelayer(R2PORT, { STEALTHPAY: V3, STEALTHPAY_V5: v4.address, RELAYER_KEY: rk2, STEALTH_RELAY_STATE: path.join(tmp, "st2.json"), STEALTH_RELAY_LOG: path.join(tmp, "r2.log") });
  const r3 = await post(RELAY2, await sign(AMOUNT / 2n, FEE, privateKeyToAccount(rk2).address, v4.address), "9.9.9.3");
  // audit 1302 L-3: the v5 address put in the plain STEALTHPAY list (no STEALTHPAY_V5): the relayer finds VERSION() == 5 itself and pauses (it would read used() on v5)
  const rk3 = generatePrivateKey(); await rpc("anvil_setBalance", [privateKeyToAccount(rk3).address, toHex(10n ** 18n)]);
  await startRelayer(R3PORT, { STEALTHPAY: SP, RELAYER_KEY: rk3, STEALTH_RELAY_STATE: path.join(tmp, "st3.json"), STEALTH_RELAY_LOG: path.join(tmp, "r3.log") });
  let s3 = null; for (let i = 0; i < 150; i++) { s3 = await fetch(RELAY3 + "/relay/stats").then(r => r.json()); if (s3.pay_paused) break; await new Promise(z => setTimeout(z, 100)); }      // audit 1304 L-10: the start-up probe pauses
  const r4 = await post(RELAY3, await sign(AMOUNT / 2n, FEE, privateKeyToAccount(rk3).address, SP), "9.9.9.4");
  ok("1302 L-3 v5 in STEALTHPAY without STEALTHPAY_V5: stats say version null (the page refuses) and the relayer pauses, nothing sent", s3.stealthpay_version == null && r4.status >= 400 && /not configured as STEALTHPAY_V5/.test(r4.error || "") && (await pub.getTransactionCount({ address: privateKeyToAccount(rk3).address })) === 0, JSON.stringify([s3.stealthpay_version, r4]));
  { const s2 = await fetch(RELAY2 + "/relay/stats").then(r => r.json()), lg3 = fs.readFileSync(path.join(tmp, "r3.log"), "utf8");
    ok("1304 L-10 the pause is sticky and visible: stats pay_enabled false with the reason, an ALERT in the log (start-up probe), on both paused relayers", s3.pay_enabled === false && /not configured as STEALTHPAY_V5/.test(s3.pay_paused || "") && s2.pay_enabled === false && /not a v5 contract/.test(s2.pay_paused || "") && /ALERT payments are paused/.test(lg3), JSON.stringify([s3.pay_paused, s2.pay_paused])); }
  // audit 1305 L-7: the pause needs STEALTH_PAY_PAUSE_AFTER bad answers in a row; below that a request is refused but payments are NOT paused
  { const rk4 = generatePrivateKey(); await rpc("anvil_setBalance", [privateKeyToAccount(rk4).address, toHex(10n ** 18n)]);
    await startRelayer(R4PORT, { STEALTHPAY: V3, STEALTHPAY_V5: v4.address, STEALTH_PAY_PAUSE_AFTER: "1000", STEALTH_PAY_PROBE_GAP_MS: "0", RELAYER_KEY: rk4, STEALTH_RELAY_STATE: path.join(tmp, "st4.json"), STEALTH_RELAY_LOG: path.join(tmp, "r4.log") });
    const RELAY4 = "http://127.0.0.1:" + R4PORT; await new Promise(z => setTimeout(z, 500));
    const r5 = await post(RELAY4, await sign(AMOUNT / 2n, FEE, privateKeyToAccount(rk4).address, v4.address), "9.9.9.5"), s4 = await fetch(RELAY4 + "/relay/stats").then(r => r.json()), lg4 = fs.readFileSync(path.join(tmp, "r4.log"), "utf8");
    ok("1305 L-7 bad identity answers below STEALTH_PAY_PAUSE_AFTER: the request is refused ('not confirmed yet'), payments are NOT paused (pay_enabled true), a WARN and no ALERT, nothing sent",
      r5.status >= 400 && /not confirmed yet/.test(r5.error || "") && s4.pay_enabled === true && !s4.pay_paused && /WARN pay contract identity not confirmed/.test(lg4) && !/ALERT payments are paused/.test(lg4) && (await pub.getTransactionCount({ address: privateKeyToAccount(rk4).address })) === 0, JSON.stringify([r5, s4.pay_paused])); }
  ok("wrong STEALTHPAY_V5 (a v4) -> payments paused, nothing sent", r3.status >= 400 && /not a v5 contract|paused/.test(r3.error || "") && (await pub.getTransactionCount({ address: privateKeyToAccount(rk2).address })) === 0, JSON.stringify(r3));

  // 4. indexer with STEALTHPAY_V5: both announcements stored with their own payers
  await rpc("anvil_mine", ["0x8"]);
  const iEnv = { ...process.env, STEALTH_CHAIN: "rh", STEALTH_KNOWN_SAFE: "0", STEALTH_RPC: RPC, STEALTH_DB: path.join(tmp, "i.db"), STEALTH_PORT: String(IPORT), STEALTHPAY: V3.toLowerCase(), STEALTHPAY_V5: SP.toLowerCase(), STEALTH_CONFIRMATIONS: "2", STEALTH_START_BLOCK: String(Number(gr.blockNumber) - 2) };
  const ip = spawn("python3", ["-B", path.join(HERE, "stealth_indexer.py")], { env: iEnv, stdio: "ignore" }); procs.push(ip);
  const J = async u => (await fetch("http://127.0.0.1:" + IPORT + u)).json();
  let rows = []; for (let i = 0; i < 80; i++) { try { rows = (await J("/stealth-api/announcements?since=0&limit=50")).rows || []; } catch {} if (rows.filter(r => r.stealth.toLowerCase() === d.stealth.toLowerCase()).length >= 2) break; await sleep(500); }
  const mine = rows.filter(r => r.stealth.toLowerCase() === d.stealth.toLowerCase());
  ok("indexer: both announcements of the address stored (PQ rows from v5 accepted as ours)", mine.length === 2 && mine.every(r => r.scheme === PQ_SCHEME_ID), "rows " + mine.length);
  ok("indexer: payers = griefer (payETH) and the signer (gasless), never the relayer", mine.map(r => r.payer).sort().join() === [griefer.address.toLowerCase(), payer.address.toLowerCase()].sort().join(), JSON.stringify(mine.map(r => r.payer)));
  ok("indexer: both rows verified (announced by our StealthPay, receipt parsed)", mine.every(r => r.verified === 1), JSON.stringify(mine.map(r => r.verified)));
  const kn = await J("/stealth-api/known?addr=" + d.stealth); ok("indexer: /known true (relayer withdraw allowed)", kn.known === true);
  // receiver scan fold: one row for the address, the other announcement listed, both payers known (withdraw to either is refused)
  const list = [], by = new Map();
  for (const r of mine) { const h = checkAnnouncementPQ(keys, r.eph, r.meta.slice(0, 4)); if (h && h.stealth === d.stealth) foldRow(list, by, { stealth: h.stealth, tx: r.tx, block: r.block, payer: r.payer, v: r.verified === 1, eph: r.eph, memo: h.memo, pq: true }); }
  ok("scan: one row, the other payment in `also`, both payers in `payers`, both carry the note", list.length === 1 && list[0].also.length === 1 && list[0].payers.length === 2 && list[0].memo === "invoice 7" && list[0].also[0].memo === "invoice 7", JSON.stringify(list.map(x => ({ also: x.also.length, payers: x.payers }))));
  console.log((fails ? "RESULT FAIL " + fails : "RESULT PASS") + " (" + (n - fails) + "/" + n + ")");
  done(fails ? 1 : 0);
} catch (e) { console.log("ERROR", e && e.stack || e); done(2); }
