# StealthPay v5: the freshness latch keyed by (stealth address, payer)

Status: code, tests and a simulation-only deploy script. NOT deployed. `web/chains.js` `stealthPayV5` and `server/chains.json`
`stealthpay_v5` are empty; while they are empty every component behaves exactly as with v4/v3.

Contract: `src/StealthPayV5.sol`. Deployed v4 (`src/StealthPay.sol`, Base `0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf`) is unchanged.

## 1. The problem (audit 1161 M-1, 1295 M-1)

v4 `_fresh()` sets `used[stealth] = true` on the first payment through the contract, whoever made it. Anyone who sees a
pending payment to `X` (the relayer, anyone the signed request is shown to, the sequencer) can call
`payETH{value: 1}(X, ...)` first. The real `payToken` / `payETH` / `payWithAuthorization` then reverts with `NotFresh`.
For the gasless path the EIP-3009 signature is bound to `X` and is lost; the payer signs again. No funds are lost, but the
payment can be blocked repeatedly and the relayer pays for reverted transactions.

What the latch is for: an honest client must not pay the same one-time address twice (two payments on one address link
two amounts to one receiver). Against an adversary it never protected anything: whoever knows `X` can always send tokens
or ETH to `X` with a plain transfer outside the contract.

## 2. Options considered

| Option | Removes the block? | New trust | Cost | Verdict |
|---|---|---|---|---|
| A. Minimum value in `payETH` | No: the attacker pays the minimum, or uses `payToken` with 1 unit | none | none | rejected |
| B. Minimum value on every path | No: only raises the attacker's price; a floor high enough to matter excludes real small payments | none | none | rejected |
| C. Latch keyed by `(stealth, payer)` | Yes, on all three entry points (section 3) | none | +155 to +321 gas | **chosen** |
| D. Latch keyed by the EIP-3009 nonce | Only for `payWithAuthorization`; `payToken`/`payETH` have no nonce | none | similar | partial; C covers it |
| E. Payer commits to `X` in a separate earlier transaction (commit-reveal) | Yes | none | one more transaction per payment, breaks the one-signature gasless flow | rejected (UX, gas) |
| F. No latch at all | Yes | none | -20k gas | rejected: loses the honest-client reuse guard |
| G. Relayer-only path / allow-list of submitters | Yes for relayed payments | the relayer | none | rejected: new trust, own-gas paths still blocked |

## 3. The design (C)

`mapping(address stealth => mapping(address payer => bool)) public usedBy;`

The payer is the account whose money moves:

| Entry point | payer | Why a third party cannot set `usedBy[X][payer]` |
|---|---|---|
| `payToken` | `msg.sender` (tokens are pulled from it) | it cannot send a transaction from the payer's account |
| `payETH` | `msg.sender` (the ETH is its own) | same |
| `payWithAuthorization` | `auth.from` (the EIP-3009 signer), NOT the submitter | the token checks the signature of `auth.from` over a nonce bound to `X`, key, tag, fee and fee recipient (`paymentNonce`, unchanged); a wrong signer reverts the whole call, latch included |

Relayer flow: the relayer is `msg.sender` of `payWithAuthorization`, but the latch is on `auth.from`, so the relayer never
latches anything for itself and one relayer can submit payments of many payers. A third party that front-runs the relayer
with the payer's own signed authorization executes exactly the signed payment (funds and fee go where the payer signed);
the relayer's own copy then reverts, as in v4.

Property kept: one payer cannot pay one address twice through the contract, on any mix of entry points (tested).

Property given up, deliberately: "one payment per stealth address". A third party can add its own payment to `X`. That
tells the third party nothing (it already knew `X`), costs it its own money, and was always possible outside the contract.

Unchanged from v4: ABI of the three pay functions, `paymentNonce` formula (it includes `address(this)`, so v4 signatures
are useless on v5 and vice versa), the ERC-5564 `Announcement` (emitted by the shared Announcer) and `Paid` events, the
metadata layout, scheme selection by blob length, PQ blob length rules, one `TOKEN` per deployment, exact-amount checks,
low-address / contract / self refusals, reentrancy lock. Added: `VERSION() == 5`. Removed: `used(address)`; replaced by
`usedBy(address,address)` (another selector, so an old client that calls `used(address)` on v5 reverts instead of
reading a wrong answer).

## 4. Residuals (not closed by v5)

- Payer self-griefing: the payer can still make its own relayed call revert (cancel the authorization, move the tokens,
  or pay the same `X` from the same account first). The relayer still loses the gas of a mined revert; the existing
  budget, per-payer count and pre-send reads stay.
- A third party can still put a dust announcement next to a real payment, copying the real PQ blob and note. The
  receiver's list shows both (section 5); the balance shown is the chain balance.
- Rebasing / blocklisting `TOKEN` and the trusted `TOKEN` address: as v4. An issuer block of the contract address stops
  the token paths for everyone; tokens sent to the contract directly stay there (no rescue function) (audit 1302 I-3).
- Shared caller contracts (audit 1302 L-6): for `payToken` / `payETH` the payer is `msg.sender`. Everyone who pays
  through one contract that anyone can drive (Multicall3 and the like) is ONE payer, so one of them can latch the pair
  for the others and the v4 front-run returns for that route. A payer must call this contract from an account only it
  controls; integrators that batch must use `payWithAuthorization` (keyed on `auth.from`). The project's own page and
  relayer are not affected.
- v4/v5 latches are independent (audit 1302 L-7): a signature made for one contract that was refused or lost stays
  valid until its `validBefore` (15 min). Section 8: the relayer's pay endpoint is stopped for at least 15 minutes
  before a switch or a rollback, so no abandoned signature of the old contract is still valid when users sign again.
- `feeRecipient == stealthAddress` is refused (`BadFee`, audit 1302 L-10), so the announced amount always equals
  what the address received.
- The latch-before-verification argument relies on the token (I-1): it reverts unless `auth.from` signed, requires
  `to == msg.sender`, uses each `(from, nonce)` once and rejects a zero signer. Known for USDC; for USDG it must be
  shown by a fork test against the real token before Robinhood Chain is switched (section 8).
- The relayer accepts only an ECDSA signature that recovers to `from`, but USDC checks a signer that has code through
  ERC-1271, not ECDSA. Shown on a Base fork (09.12, audit 1305 L-3): a payer with an EIP-7702 delegation signs a valid
  ECDSA authorization, the relayer's check passes, and USDC reverts with "FiatTokenV2: invalid signature". The relayer's
  gas estimate catches it, so the request is refused before anything is sent ("the transaction would fail on chain").
  Such payers (and contract wallets) cannot use the gasless path; they use `payToken`. A delegation set between the
  estimate and inclusion makes the relayer's transaction revert at its gas cost (self-griefing, audit 1304 L-14).
- The holder of a stealth address X can make payments to X revert by giving X an EIP-7702 delegation (X then has code,
  `NotFresh`). Only the holder of X can do this, to payments to itself (audit 1305 L-2); receivers should not leave a
  delegation on a one-time address. `NotFresh` covers four cases (low address, the contract,
  an address with code, a used pair); off-chain code reads `usedBy` to tell them apart (I-4).

## 5. Indexer, relayer and web: what changes

The announcement and event format is identical, so the indexer needs no schema change. What changes is the assumption
"one announcement per stealth address through our contract":

- Indexer (`server/stealth_indexer.py`): rows are keyed by `(tx, log_index)` already. `STEALTHPAY_V5` (env) or
  `chains.json` `stealthpay_v5` is put first in the pay-contract list (current), the `STEALTHPAY` list follows as
  previous contracts (`/known`, verified unchanged). Two rows for one address simply both exist. An empty
  `STEALTHPAY_V5=` counts as not set (audit 1302 M-5).
  - Payer (audit 1302 M-2): the payer of a row is the payer of THAT announcement's payment: the Transfer to the stealth
    address with the announced amount right before the announcement; if it comes from the pay contract
    (`payWithAuthorization`), the nearest earlier Transfer into that contract of at least that amount, whose
    `AuthorizationUsed` authorizer (when present) must be the same address. Zero-value Transfers never count. For an
    ETH row the payer is `tx.from` only when the transaction went straight to the pay contract; through any other
    contract no payer is stored (empty), so nobody can be named as payer by a zero-value `transferFrom`.
  - Configured pay contracts are recorded at every start (`meta.pay_contracts`, audit 1302 M-5, 1304 M-2), not on their
    first row: one can never silently leave the config (the indexer refuses to start and names it), and one that is
    new to a database with a head needs `STEALTH_NEW_PAY_FROM_BLOCK` once (re-read from its deploy block, its rows'
    payer and paid recomputed). Rollback = `STEALTHPAY_V5=off` and append v5 to `STEALTHPAY` (section 8);
    `STEALTH_DROP_PAY_CONTRACTS=<addr>` drops one on purpose for one start.
- Relayer (`server/relayer.mjs`): when v5 is configured it is the pay contract; the freshness read before gas is
  `usedBy(stealth, auth.from)` instead of `used(stealth)`; `VERSION()` must answer 5 before the first payment
  (a wrong address pauses payments, nothing is sent), and its `TOKEN()` / `ANNOUNCER()` must be this chain's
  (audit 1302 L-4). A v5 found in the plain `STEALTHPAY` list without `STEALTHPAY_V5` pauses payments too (L-3).
  `/relay/stats` reports `stealthpay_version: 5` (else null). Its "already used" text says that THIS wallet has paid
  the address (v5 meaning, L-1).
- Web (`web/chains.js` `stealthPayV5`, `web/app.js`, `web/pay-auth.js`, `web/chain-read.js`): `payContractOf(chain)`
  picks v5 when set; the read before the wallet prompt is `usedBy(stealth, connected account)`; `VERSION()` is checked
  once per session, with `TOKEN()` and `ANNOUNCER()` (L-4); the relayer's `stealthpay_version` must match (L-3).
  The scan keeps one row per address (balances and withdraws are per address); one announcement = one index row id
  (two in one transaction are two); the headline row is the verified payment of the largest amount, and when an
  address got several payments the headline is the chain balance and every payment is listed on its own line with
  amount, note state and transaction (at most 10 shown) (L-2). A withdraw to the headline payment's payer is refused;
  to a payer of another payment of that address it needs a confirmation (M-2).
  - Lost answer (audit 1302 M-1): a gasless payment whose answer was lost is found by the payer's own authorization
    (`AuthorizationUsed(payer, nonce)` of the token), never by the last `Paid(stealth)`, which anyone can add.
  - "Not fresh" in v5 (L-1): the page reads its own authorization and `usedBy(address, wallet)` first; if either is
    set it follows the existing payment or says "do not pay again"; only when both are clear does it ask for a new
    signature, saying the earlier one stays valid until its expiry.
  - A reverted relayed transaction (L-5): the page checks whether the same authorization was used in another
    transaction and follows that one.
- The relayer and the page must name the same contract (the payment nonce binds it): set both configs together.

## 6. Gas (execution gas, same conditions, PQ blob with a 128-byte note; `forge test --match-test gas_v4_vs_v5 -vv`)

| Entry point | v4 | v5 | delta |
|---|---|---|---|
| `payToken` | 105,133 | 105,288 | +155 |
| `payETH` | 106,758 | 106,913 | +155 |
| `payWithAuthorization` | 174,736 | 175,121 | +385 |

The delta is the second keccak of the nested mapping slot (and, for `payWithAuthorization`, reading `auth.from` from
calldata and the `feeRecipient != stealthAddress` check of audit 1302 L-10). Calldata, intrinsic gas and the L1 data fee are unchanged (same ABI and arguments).

## 7. Tests

- `test/StealthPayV5.t.sol`: unchanged v4 behaviour; same-payer reuse refused on every path; the dust front-run matrix
  (dust by `payETH`, `payToken`, `payWithAuthorization` or the relayer's own `payETH`, then the real payment by each of
  the three entry points) all succeed; the exact v4 griefing test now passes; fuzz over dust amount, griefer, path and
  key type; gas v4 vs v5.
- `test/ForkV5.t.sol` (Base fork, real Announcer and USDC): dust then real gasless / `payToken` / `payETH` all land;
  the same attack on v4 still blocks.
- `server/test_v5_e2e.mjs` (Robinhood Chain fork, real relayer and indexer processes).
- `server/test_web_units.mjs`: config empty, selectors, fold of several announcements.

## 8. Deploy (not done)

The script's broadcast gate runs inside `run()`. A `forge script --resume` may resend a saved sequence without running it
again, and `vm.envOr` also reads a project `.env`; a set `DEPLOYER_KEY` takes priority over `--account` / `--ledger`.
So the gate is a guard against a mistyped command, not a control: the on-chain step below follows every broadcast and
every resume (audit 1304 L-15).

Run the script only through `ops/deploy_v5.sh` (audit 1305 L-4/L-5): it takes the signer from a key file and hands it to
forge explicitly (the script refuses an environment `DEPLOYER_KEY`, which forge would also read from a project `.env`;
`.env` and `*.env` are git-ignored), passes `EXPECT_DEPLOYER` (checked against the script's sender on broadcast), refuses
`resume` without the confirm phrase (forge 1.6 does not run `run()` on `--resume`, checked on a fork) and refuses chain
4663 until the USDG test below has passed (L-6). Production runbook: `ops/deploy_v5_base.md`.
`script/DeployStealthPayV5.s.sol` simulates by default; `--broadcast` additionally needs
`V5_DEPLOY_CONFIRM=deploy-v5-<chainid>`, passed inline on the broadcast command only (never exported or kept in a sourced
file); prefer a keystore or hardware signer to `DEPLOYER_KEY` (audit 1302 I-5). The token and announcer come from a
table in the script (8453 USDC, 4663 USDG, ERC-5564 announcer); the env values must equal it (L-8). Confirm the two token
addresses against the issuers' published addresses first. The script's own checks run on forge's local simulation and
prove nothing about the chain (L-9).

Mandatory on-chain step before any config change (L-9):
1. `cast code <addr>` is not empty; `VERSION()` = 5; `TOKEN()` and `ANNOUNCER()` equal the table; the source is verified
   (Sourcify exact match).
2. Robinhood Chain only: a fork test against the real USDG implementation that asserts three reverts with `usedBy`
   unchanged (wrong signer, a direct `receiveWithAuthorization` from a non-payee, a reused nonce); record the token
   implementation address (I-1). Also (audit 1304 L-16): two different signers with the SAME nonce both succeed
   (nonce state is per authorizer); a changed `amount`, `validAfter` or `validBefore` reverts; record the order of
   USDG's `AuthorizationUsed` and `Transfer` logs (the indexer expects `AuthorizationUsed` right before the `Transfer`,
   as USDC emits them) and add a receipt in that order to the indexer test.
3. Audit 1304 L-17: one small live `payToken` and one live `payWithAuthorization` through the new address on each chain
   (the indexer started with it, section "Switch" step 1) before the page or relayer is switched. On chain 4663 (Orbit)
   broadcast with a gas-limit margin (`--gas-estimate-multiplier 200`): forge's estimate may omit the parent-chain cost.

Switch, in this order (audit 1304 M-2; each step waits for the one before):
1. Indexer first: set `STEALTHPAY_V5` (or `server/chains.json` `stealthpay_v5`), keep `STEALTHPAY=<v4>,<v3>`, and start it
   once with `STEALTH_NEW_PAY_FROM_BLOCK=<v5 deploy block>`. A pay contract new to a database that already has a head
   is refused without it: the indexer goes back to that block, re-reads it, and recomputes payer and paid of that
   contract's rows (PQ rows through a contract the indexer did not know were dropped, scheme-1 rows got `tx.from`).
   Remove the variable afterwards. Confirm `/head` advances and the start line lists v5.
2. Once, on every indexer that ran before the 1302 payer rule: `stealth_indexer.py --refill-payers` (service stopped).
   Old rows keep the payer of the first-Transfer rule until then (audit 1304 L-1); the indexer logs an ALERT at each
   start until it has been run. It also rewrites the static pages.
3. Pause the relayer's pay endpoint for at least 15 minutes: `STEALTH_PAY_PAUSE=1` and restart. Stats then say
   `pay_enabled: false`, so the page asks for no signature (`PAY_VALID_S`, L-7, audit 1304 L-11). The relayer refuses a v5
   authorization that lives longer than 15 minutes (+120 s skew); a v4 authorization is not capped, which is why the
   pause is needed.
4. Relayer: set `STEALTHPAY_V5` in its env (or rely on `chains.json`), remove `STEALTH_PAY_PAUSE`, restart. Its start
   line names the pay contract and where it came from (audit 1304 L-12); a definite identity mismatch pauses payments
   at start-up with an ALERT and `pay_paused` in stats (L-10).
5. Publish the page with `web/chains.js` `stealthPayV5` last.

Rollback (audit 1302 M-5, 1304 L-12/L-13): never remove v5 from the indexer. Publish the page without
`stealthPayV5`, pause the pay endpoint for 15 minutes (`STEALTH_PAY_PAUSE=1`), then in BOTH env files set
`STEALTHPAY_V5=off` (an empty value falls through to `chains.json`) and append the v5 address to `STEALTHPAY` as a
previous contract (`STEALTHPAY=<v4>,<v3>,<v5>`): one edit serves the indexer (v5 rows stay ours) and the relayer (a stuck
send to v5 can still be replaced). `STEALTHPAY_LEGACY` is read by the indexer only. On a chain where v5 is the only pay
contract (`STEALTHPAY=<v5>`, audit 1304 L-3) the relayer then finds a v5 that is not configured as v5 and keeps payments
paused, which is the rollback there; the indexer still indexes it. The indexer refuses to start if a pay contract it
served is missing, and also if a new one appears without `STEALTH_NEW_PAY_FROM_BLOCK` (above), so a rollback or a switch
done in the wrong order stops loudly instead of hiding v5 payments. `STEALTH_DROP_PAY_CONTRACTS` is for one start only;
the indexer logs an ALERT on every start while it is set (audit 1304 L-2). When the pay-contract set changes, the static
history pages are rewritten (their `verified` follows the set) and the manifest version goes up.
