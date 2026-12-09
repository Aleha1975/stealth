# StealthPay v5 and st3 links: status of audit 1302 findings and accepted residuals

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
