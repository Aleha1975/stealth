# StealthPay v4 and the PQ scheme: accepted residuals (audit 1295)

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
- A reverted PQ `payWithAuthorization` carries 1.1-1.4 KB of calldata, so a blocked relay costs the relayer more
  (its L1 data fee is now counted in the budget, audit 1295 L-11).
- The NatSpec at `src/StealthPay.sol:25-28` describes only the `payToken` case and says the attack needs the
  sequencer; that is not so (a relayer or anyone the signed request is shown to sees the address).

Off-chain mitigations in place (unchanged, they cover v4):
- relayer `/relay/pay` reads `used(stealth)` before it spends gas and answers `stealth address already used: ...`
  (honest refusal, charged to the network, not the signer);
- the web client reads `used(stealth)` right before the wallet prompt, and on `NotFresh` or that refusal derives
  a new one-time address and asks again (gasless: up to two new addresses; own gas: once, after the user agrees).

Next deployment (not planned yet): bind the latch to the payer, or require a minimum value in `payETH`.

## L-8: an st2 link has no checksum (documented, needs a new link version)

A damaged ML-KEM part of an st2 link still parses (only its length is checked); a payment to it cannot be found
and is lost. A checksum changes the link format, so it comes with link version st3, together with the
independent ML-KEM seed: `docs/pq-seed-v3.md` section 5 (4-byte keccak checksum over chain and keys, strict
base64url, known chain only, FIPS 203 encapsulation-key check). Until then: the app offers the st2 link only
through copy buttons and the pay link; the payer side keeps the curve checks on the two secp256k1 keys.

## H-1: the ML-KEM key is derived from the wallet signature (documented now, design for st3)

What holds today: privacy against an attacker who starts from the public link and the chain data. An attacker
who later breaks the receiving wallet's own ECDSA key re-creates the signature and all keys, ML-KEM included.
Funds stay under ECDSA. The receive page, the landing page (#quantum), Blueprint 15 (15.6.1) and the header of
`web/stealth-pq.js` say this. Fix design (random seed with backup phrase/file, or signature plus passphrase;
link version st3; migration from st2): `docs/pq-seed-v3.md`.
