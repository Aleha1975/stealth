# StealthPay v5 and st3 links: status of audits 1302, 1304 and 1305 and accepted residuals

Code: branch `v5-st3`. StealthPay v5 (`src/StealthPayV5.sol`) is NOT deployed; `web/chains.js` `stealthPayV5` and
`server/chains.json` `stealthpay_v5` stay empty. Design and rollback: `docs/stealthpay-v5.md`; st3: `docs/pq-seed-v3.md`.

## Fixed in round 2

| Finding | Change | Regression test |
|---|---|---|
| M-1 lost answer found by `Paid(X)` | The page follows a used authorization by `AuthorizationUsed(payer, nonce)` (`authUsedFilter`), never by the last `Paid(stealth)` | `test_web_units.mjs` "1302 M-1" (dust `Paid(X)` mined later is not picked) |
| M-2 indexer payer = first Transfer | Payer bound to the announcement's own payment (Transfer to X of the announced amount before the announcement; through the contract: the earlier Transfer into it, `AuthorizationUsed` authorizer must match; zero-value Transfers ignored; ETH via another contract: no payer). `_rc_key` covers `rc.to` and `AuthorizationUsed`. Page: the headline payment's payer is refused, other payers need a confirmation | `test_indexer_audit.py` "1302 M-2" (paths A and B, two payments in one tx, payToken, payETH) |
| M-3 fingerprint not shown to the payer | Shown under the "to" field and in the confirmation, for the link actually paid; own gas asks before the wallet prompt | `test_web_units.mjs` "1302 M-3" |
| M-4 st2 link under the st3 label | `receiveBoxText` writes label, note and older note on every `st3Show`; account change runs `st3Reset` | `test_web_units.mjs` "1302 M-4" |
| M-5 rollback removed v5 from the indexer | Empty `STEALTHPAY_V5` = not set (indexer and relayer); the indexer remembers served pay contracts and refuses to start when one is missing; rollback = move to `STEALTHPAY_LEGACY` | `test_indexer_audit.py` "1302 M-5" |
| L-1 not-fresh asked for a new signature | v5: reads own authorization and `usedBy(X, wallet)` first; texts corrected (page and relayer) | `test_web_units.mjs` "1302 L-1", `test_v5_e2e.mjs` |
| L-2 dust took the headline | One announcement = one index id; headline = verified payment of the largest amount; several payments: balance headline, one line per payment (max 10) | `test_web_units.mjs` "1302 L-2" |
| L-3 "is v5" not compared | Page requires `stats.stealthpay_version` to match; relayer pauses when the pay contract answers `VERSION() == 5` without `STEALTHPAY_V5` | `test_v5_e2e.mjs` "1302 L-3", `test_web_units.mjs` |
| L-4 only `VERSION()` checked | Page and relayer also require `TOKEN()` and `ANNOUNCER()` of v5 to be this chain's | `test_web_units.mjs` "1302 L-4", `test_v5_e2e.mjs` (v5 accepted) |
| L-5 reverted relayed send | Page checks the authorization state and follows the transaction that used it | `test_web_units.mjs` "1302 L-5" |
| L-8 deploy script trusted env | Token / announcer from a per-chain table; env values must equal it | simulated on a Base fork; swapped values refused |
| L-9 script labels | Checks labelled simulation-only; resume context labelled as broadcast; mandatory on-chain step in the design note section 8 | doc |
| L-10 `feeRecipient == stealthAddress` | Refused with `BadFee` in v5 (not deployed, so the source can change) | `test/StealthPayV5.t.sol` |
| L-11 `?to=` inside an st3 link | Only this site's pay links are unwrapped | `test_web_units.mjs` "1302 L-11" |
| L-12 phrase gate | Phrase hidden while typed back, paste/drop refused, fields cleared on every exit path | `test_web_units.mjs` "1302 L-12" |
| L-13 BIP-39 seed accepted 1/256 | Clashing secrets never created, refused at restore | `test_web_units.mjs` "1302 L-13" |
| L-15 scan with a set added mid-way | Key-set snapshot; the end message says so; restore always says "Scan again" | `test_web_units.mjs` "1302 L-15" |
| L-16 link in the query string | Pay links use `#to=` (fragment, not sent to the server); `?to=` still read | `test_web_units.mjs` "1302 L-16" |
| I-7 (part) | The list of payments per address is bounded (10 shown) | `test_web_units.mjs` "1302 L-2" |

## Accepted (documented, not changed in code)

- **L-6 shared caller contracts.** For `payToken` / `payETH` the payer is `msg.sender`; everyone who pays through a
  contract anyone can drive (Multicall3) is one payer. The project's page and relayer never use such a route. Stated
  as residual (4) in the contract header and in `docs/stealthpay-v5.md` section 4: batching integrators must use
  `payWithAuthorization`. A code fix would need the payer in the call data, which changes the ABI.
- **L-7 v4/v5 latches are independent.** Process rule in `docs/stealthpay-v5.md` section 8: the pay endpoint is
  stopped for at least `PAY_VALID_S` (15 min) before a switch or a rollback, so no abandoned old-contract signature is
  valid when users sign again.
- **L-14 st3 keys on a chain without the PQ scheme.** The page never produces such a link and does not scan st3 keys
  there; stated in `docs/pq-seed-v3.md`. Funds stay derivable from phrase plus wallet.
- **I-1 USDG behaviour.** A fork test against the real USDG is a precondition before Robinhood Chain is switched
  (design note section 8); not runnable before v5 is deployed there.
- **I-2 contract and 7702 wallets** use `payToken`; documented. **I-3** stray funds / issuer block: documented.
  **I-4** one `NotFresh` error for four cases: off-chain code reads `usedBy`; a separate error belongs to a later
  version. **I-5** deployer key hygiene: keystore / hardware signer recommended, confirmation passed inline only.
  **I-6** restore under another account: warns when a link / fingerprint is given or this browser made other links.
- **I-7 (rest).** The 120-second post-withdraw balance cap can hide a second payment that lands in that window until
  it expires (next scan); `paymentNonce` does not include `amount` (only one of two such signatures can execute; the
  page derives a new address per attempt).

## Audit 1304 (round 2 review of a442fb2)

### Fixed in round 3

| Finding | Change | Regression test |
|---|---|---|
| M-1 same-tab `#to=` kept the old receiver | `hashchange` / `popstate` re-read the URL link into the field, re-run `showScheme`, reload for another chain; at pay time a field filled from the URL is refused if the URL now holds another link | `test_browser_e2e.mjs` (same-tab `#to=` replaces the receiver, rh and base), `test_web_units.mjs` "1304 M-1" |
| M-2 contract unknown to the indexer while paid through | Every configured pay contract is recorded at start-up; a contract new to a database with a head is refused until `STEALTH_NEW_PAY_FROM_BLOCK` is given once (head rewound to it, its rows' payer/paid recomputed); docs section 8 order: indexer, relayer, page | `test_indexer_audit.py` "1304 M-2" (6 checks incl. the wrong-way rollback) |
| L-1 old rows keep the round-1 payer | `--refill-payers` mandatory step in section 8; ALERT at each start until it ran (meta flag) | doc + log |
| L-2 static pages / drop variable | Pages rewritten and version bumped when the pay-contract set changes; ALERT on each start while `STEALTH_DROP_PAY_CONTRACTS` is set | `test_indexer_audit.py` |
| L-3 rollback on a v5-only chain | Start error names the case; section 8 documents it (relayer stays paused) | doc |
| L-4 restore compare rejected `#to=` links | Compare goes through `linkFromInput`, then `parseMetaV3` | `test_web_units.mjs` "1304 L-4" |
| L-5 own-gas fingerprint confirm unreachable | Condition `m.fp && (own \|\| token !== "TOKEN")` | `test_web_units.mjs` "1302 M-3" (updated) |
| L-6 automatic re-sign on an unconfirmed "used" | v5 with both reads false: stop, say the signature stays valid until its expiry; no retry | `test_web_units.mjs` "1304 L-6" |
| L-7 stale revert follow-up | Authorization read at the receipt's block; when unused, the page says the signature stays valid and may be public until HH:MM | `test_web_units.mjs` "1304 L-7/L-8" |
| L-8 relayed success not tied to the payer | Success needs the payer's own `AuthorizationUsed`; the follow-up also runs for a mined-but-unexpected receipt | `test_web_units.mjs` "1304 L-7/L-8" |
| L-9 no warning without fingerprint | On a `pq` chain a link without fingerprint says so under the field and in the confirmation | `test_web_units.mjs` "1304 L-9" |
| L-10 per-request pause | Start-up probe; a definite mismatch pauses for good: `pay_enabled: false`, `pay_paused`, ALERT, refusal before any RPC read | `test_v5_e2e.mjs` "1304 L-10" |
| L-11 (part) 15-minute rule | `STEALTH_PAY_PAUSE=1` (stats `pay_enabled: false`); v5 authorizations longer than 900 s + 120 s refused | `test_web_units.mjs` "1304 L-11/L-12" |
| L-12 no env off switch | `STEALTHPAY_V5=off` (indexer and relayer); relayer start line names the pay contract and its source | `test_indexer_audit.py`, `test_web_units.mjs` |
| L-13 rollback line omitted the relayer | Env examples and section 8: `STEALTHPAY_V5=off` and append v5 to `STEALTHPAY` | doc |
| L-14 payer with code | Design note corrected (delegated EOAs pass; self-griefing only) | doc |
| L-15 resume gate | Section 8: the gate is not a control; the on-chain step follows every broadcast and resume | doc |
| L-16 (docs) USDG test list | Section 8: same nonce from two signers, changed amount/window, USDG log order into the indexer test | doc |
| L-17 deployment checklist | Section 8: live smoke `payToken` + `payWithAuthorization` per chain before the switch; gas margin on 4663 | doc |
| I-3 leftover payer paths | No log position or no `rc.to`: nobody is named | `test_indexer_audit.py`, `test_web_units.mjs` |
| I-5 BIP-39 rule only in JS | `seed_clash()` in `pq_ref.py`, normative paragraph in `docs/pq-seed-v3.md`, vectors asserted clean | `test_pq.mjs` (vectors) |
| I-6 (part) | Scan message spacing; a failed compare clears the phrase | `test_web_units.mjs` "1304 I-6" |

### Accepted / open, with reasons

- **L-11 (rest).** v4 authorizations are not capped by the relayer (old clients and the fork suite sign 1 h; a cap would
  change v4 behaviour in production); the 15-minute `STEALTH_PAY_PAUSE` in section 8 covers the switch. The watcher does
  not persist `validBefore` for a stuck send; a re-broadcast of an expired authorization reverts at the relayer's gas
  cost only. Left for the relayer budget work (out of this scope).
- **L-14 (code).** No `getCode(from)` read: one more RPC per request in the relayer's budgeted path and a contract
  change would re-open the gas/ABI review; the effect is self-griefing of the relayer's gas, bounded by its budget.
- **L-16 (proof).** The USDG properties can only be shown on a fork of the real token, which is the precondition in
  section 8. Adding `auth.from` to `paymentNonce` would remove the dependency; kept for a decision with the deploy
  (changes the signed nonce format the page and relayer compute).
- **I-1 self-payment.** Only the key holder of X can do it and nobody else is misled; kept out of the contract to avoid
  a bytecode change in a converging round.
- **I-2** announcer code-hash pin: optional; the script's table is the control. **I-4** "used or cancelled" and the
  block-rate span: worst case is a "check before paying again" message. **I-6 (rest)** fragment in browser history,
  Announcer copies counted as unverified rows: by design. **I-7** different amount for one nonce: self-inflicted, nothing
  double-spent. **I-8** reverting `TOKEN()`/`ANNOUNCER()` read: fails closed. **I-9** Solidity notes: by design.

## Audit 1305 (clean round: 0 Critical, 0 High, 0 Medium; code 9c88d71)

### Fixed before the Base deployment

| Finding | Change | Test |
|---|---|---|
| L-4 env `DEPLOYER_KEY` overrides the signer; `.env` not ignored | The script refuses an env `DEPLOYER_KEY`, requires `EXPECT_DEPLOYER` = sender on broadcast and logs the deployer; `ops/deploy_v5.sh` hands the key to forge as `--private-key` and unsets it; `.env` / `*.env` git-ignored | `test/DeployStealthPayV5.t.sol`, `server/test_deploy_v5.py` |
| L-5 `--resume` skips the checks | Confirmed on forge 1.6 (a resume does not run `run()`); `ops/deploy_v5.sh` refuses resume (and broadcast) without the confirm phrase, and a second broadcast while a saved sequence exists | `server/test_deploy_v5.py` |
| L-6 chain 4663 accepted before the USDG test | `tokenFor(4663)` reverts; the wrapper accepts 8453 only | `test/DeployStealthPayV5.t.sol`, `server/test_deploy_v5.py` |
| L-7 one odd answer pauses the relayer | The pause needs `STEALTH_PAY_PAUSE_AFTER` (default 3) bad identity answers in a row; below that a request is refused with "not confirmed yet" and a WARN; a good answer resets; the start-up probe reads up to that many times | `server/test_v5_e2e.mjs` "1305 L-7" |

### Accepted / documented, with reasons

- **L-1 a signed authorization outlives a failed submission.** The contract is frozen for this deployment (no source change
  after a clean audit). The relayer refuses v5 authorizations longer than 15 min (+120 s), the page signs 900 s and, on an
  unconfirmed failure, tells the payer the signature stays valid until HH:MM and not to pay again before then (1304 L-6/L-7).
  An on-chain window cap or a page-side `cancelAuthorization` belongs to the next contract version.
- **L-2 the holder of X can block payments to X with a 7702 delegation.** Self-inflicted by the receiver; documented in
  `docs/stealthpay-v5.md` section 4 (the contract header sentence stays as is: no source change). A separate error for
  "address has code" belongs to the next version.
- **L-3 7702-delegated payers on USDC.** Confirmed on a Base fork: USDC checks the delegated payer through ERC-1271 and
  reverts; the relayer's estimate refuses it before sending, so no relayer gas is lost. Docs corrected. A `getCode(from)`
  read in the page (to steer such payers to `payToken` with a clear message) is a page change for a later round.
- **L-8 database without `pay_contracts` adopts a new contract.** Only the first start of the guard on a pre-guard database
  is affected; the Base cutover (`ops/deploy_v5_base.md` step 4c) re-reads from the v5 deploy block with `--rewind`
  instead of relying on `STEALTH_NEW_PAY_FROM_BLOCK`.
- **L-9 `payer_rule` set although rows were skipped.** A skipped row has no readable receipt; `--refill-payers` prints
  `checked`/`changed`, and the cutover runs it once by hand. Counting skipped rows is a small indexer change for later.
- **L-10 `STEALTH_NEW_PAY_FROM_BLOCK` not checked against head / not per contract.** Operator input used once in the
  runbook, with the deploy block read from the broadcast receipt; not used at all in the Base cutover (see L-8).
- **L-11 a fragment change during the send flow.** The payment still goes to the receiver the user confirmed; only the
  screen changes. An in-flight lock for `onUrlTo` is a page change for a later round.
- **L-12 an opener window can swap the receiver in place.** The user still confirms; st3 links show the fingerprint in
  the confirmation. `Cross-Origin-Opener-Policy: same-origin` is a server (nginx) change, outside this round's no-server
  rule; listed for the next nginx deploy.
- **I-1 to I-8.** Informational; no change: shared ERC-1271 wallets (I-1), 1-wei announcements and copied keys (I-2,
  the scanner keeps all rows), the address floor as a sanity check (I-3), exact balance checks vs. a fee-on-transfer
  upgrade (I-4, fails closed), shared callers (I-5, known), relayer state gaps (I-6, fail closed), indexer alert
  precision and `/known` closed during a rewind (I-7, documented in the runbook), page notes (I-8).
