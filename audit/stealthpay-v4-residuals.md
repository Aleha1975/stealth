# StealthPay v4 and the PQ scheme: accepted residuals (audit 1295, updated for audit 1296)

Contract: Base `0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf` (Sourcify exact match). The deployed bytecode matches
`src/StealthPay.sol` including the metadata hash, so the source is NOT edited for wording. Where the NatSpec differs,
this file and `audit/stealthpay-v3-residuals.md` are the current statement.

## M-1: a 1-wei payment to a pending stealth address blocks the real payment (known, accepted)

Same mechanism as audit 1161 M-1 (see `stealthpay-v3-residuals.md`): `_fresh()` is shared by `payToken`,
`payWithAuthorization` and `payETH`; anyone who sees a pending payment to `X` can call `payETH{value: 1}(X, ...)`
first. The real call reverts with `NotFresh`; for `payWithAuthorization` the signature is lost and the payer
signs again. No funds are lost. The contract is immutable; a fix needs a new deployment.

What v4 adds:
- The blocking call can carry a copy of the victim's PQ blob, note included. The receiver's wallet then shows a
  1-wei ETH payment with the real note and never the real payment.
- A reverted PQ `payWithAuthorization` carries 1.1-1.4 KB of calldata, so a blocked relay costs the relayer more.
  Its L1 data fee is counted in the budget for the send and its receipt (audit 1295 L-11) and, since audit 1296
  L-1, for replacements (fresh L1 read, per-transaction ceiling re-applied) and gap fills (padded estimate; fills
  have no receipt reconciliation).
- The NatSpec at `src/StealthPay.sol:25-28` describes only the `payToken` case and says the attack needs the
  sequencer; that is not so (a relayer or anyone the signed request is shown to sees the address).

Omitted before (audit 1296 L-14):
- "No funds are lost" holds for payer and receiver. The relayer loses the gas of a mined revert (L2 + L1 data fee)
  and the payer loses one of its daily relays (`STEALTH_RELAY_PAY_PER_PAYER`, 20).
- The payer itself can make its own relayed call revert between the estimate and inclusion (send `payETH{value: 1}`
  to its own one-time address, move the USDC away, or cancel the authorization). The relayer still pays intrinsic
  and calldata gas and the L1 fee of a ~1.9 KB transaction and collects no fee; the payer chooses the blob size.
  The loss is counted in the day's budget; once the budget is spent, gasless service stops for everyone until the
  day rolls. The payer fee is compared with nothing but `PAY_FEE_MIN` (no fee floor in ETH terms yet).
- "Right before the wallet prompt" is loose: two more reads and the confirmation dialog sit between the freshness
  read and the signature.
- The automatic new-address retry applies to refusals (`NotFresh` at the estimate, the relayer's `used()` read).
  A relay that is mined and reverts is not retried automatically; the payer sees "the payment reverted" and pays
  again.
Accepted for now; candidates for the next relayer round: an ETH-terms fee floor or an alert when the estimate far
exceeds the fee, and a per-payer revert cap much lower than 20.

Off-chain mitigations in place (unchanged, they cover v4):
- relayer `/relay/pay` reads `used(stealth)` before it spends gas and answers `stealth address already used: ...`
  (honest refusal, charged to the network, not the signer);
- the web client reads `used(stealth)` right before the wallet prompt, and on `NotFresh` or that refusal derives
  a new one-time address and asks again (gasless: up to two new addresses; own gas: once, after the user agrees).

Next deployment (not planned yet): bind the latch to the payer, or require a minimum value in `payETH`.

## L-8: an st2 link has no checksum (documented, needs a new link version)

A damaged ML-KEM part of an st2 link still parses; only its length is checked by our parser, and at pay time
`ml_kem768.encapsulate` also rejects coefficients >= 3329, so part of the damage is refused before signing
(audit 1296 I-3). Other damage leaves a payment that cannot be found and is lost. A checksum changes the link format, so it comes with link version st3, together with the
independent ML-KEM seed: `docs/pq-seed-v3.md` section 5 (4-byte keccak checksum over chain and keys, strict
base64url, known chain only, FIPS 203 encapsulation-key check). Until then: the app offers the st2 link through
copy buttons and the pay link, and also shows the full string as selectable text; the pay field accepts typed or
pasted input (audit 1296 I-3). The payer side keeps the curve checks on the two secp256k1 keys.

## H-1: the ML-KEM key is derived from the wallet signature (documented now, design for st3)

What holds today: privacy against an attacker who starts from the public link and the chain data. An attacker
who later breaks the receiving wallet's own ECDSA key re-creates the signature and all keys, ML-KEM included.
Funds stay under ECDSA. The receive page, the landing page (#quantum), Blueprint 15 (15.6.1) and the header of
`web/stealth-pq.js` say this. Fix design (random seed with backup phrase/file, or signature plus passphrase;
link version st3; migration from st2): `docs/pq-seed-v3.md`.

## Audit 1296 M-1: old PQ view tags (client fix for new payments; old ones stay on chain)

The PQ view tag was `s_h[0]`. After a one-time address signs (every withdrawal), a quantum attacker gets
`s_h = dlog(P_stealth) - dlog(P_spend)` for each candidate link, and the old tag gives a 1-in-256 test per payment
without breaking ML-KEM. New payments use `keccak256("loophole/pq/v1/tag" || S || ss || keccak256(ct))[0]`; the
receiver accepts both forms. No contract change (the contract does not check the tag). Payments made before the
change keep the old tag on chain; stated in Blueprint 15.2.4 / 15.6.2, the landing page and the receive note.

## Audit 1296 M-2: NatSpec of the deployed v4 source

`src/StealthPay.sol:35-36` says "only the link between a payment and its receiver is protected against a future
quantum computer". The source is part of the exact-match verification and is not edited. The statement that
applies: the link is protected against a quantum attacker who starts from the public link and the chain data,
for payments made with the quantum-private scheme; not against an attacker who breaks the receiving wallet's own
ECDSA key (Blueprint 15.6.1), not for scheme-1 payments to the same keys (15.6.3), and with the old-tag hint of
15.6.2 for payments made before that change.
