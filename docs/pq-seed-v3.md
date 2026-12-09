# Design note: independent ML-KEM seed and link version st3

Status: partly implemented (branch v5-st3), not deployed. Answers audit 1295 H-1 (options a + b) and L-8 (link
checksum); revised for audit 1296 M-1 (view tag), M-3 (local copy), L-10 to L-13, I-2 and I-3.

Implemented (`web/stealth-pq.js`, `web/app.js`, `web/app.html`, `web/chains.js`; vectors from `server/pq_ref.py` in
`web/pq_vectors.json` with `"kind": "st3"`; tests in `server/test_pq.mjs` section 9):
- section 3 key material (d, z bound to the account; spend3/view3 from m and the canonical rs);
- mode 3a with the 24-word privacy phrase as the backup (own checksum byte, full re-entry before the link is shown);
- local copy option 3 only: nothing secret is stored; the phrase is asked in each session; only the public
  fingerprints of links created in this browser are kept (localStorage), to compare on restore;
- section 5 link format and every parsing rule (strict base64url, known chain, version and length, checksum, curve
  points, FIPS 203 ek check), 80-bit fingerprint;
- section 6 migration: Restore / Create, several st3 sets per session (restoring adds), the st2/v1 links in an
  "older links" box with the one-line warning, scan with every set, row labels by matching set (st3 / st2 older link /
  classic) and old-tag rows labelled; payer accepts st2 and st3, refuses st3 on `pq: false` chains before signing;
- section 7 wording for mode 3a (without the backup-file and browser-unlock clauses, which are not built).

Audit 1302 changes (round 2):
- M-3: the payer sees the 80-bit fingerprint of the link that is actually paid, under the "to" field and in the
  confirmation (own-gas payments ask before the wallet prompt), with the instruction to compare all 20 characters.
- M-4: with no active st3 set the receive box always shows the st2 label and note (no st3 claim, no fingerprint of an
  earlier account); an account change resets the st3 box.
- L-11: only this site's own pay links are unwrapped (`#to=`, then `?to=`); a bare `st3:` text is never unwrapped,
  so `st3:<a>?to=st3:<b>` is refused by the parser instead of paying `<b>`.
- L-12: the phrase is hidden while it is typed back; paste and drop into the confirm field are refused; phrase fields
  and the pending secret are cleared on Restore / Create, on an account change and on `pagehide`.
- L-13: a secret whose phrase would also pass the BIP-39 checksum (`SHA-256(m)[0]` equal to our check byte, 1 in 256)
  is never created (redrawn), and such a phrase is refused at restore, so a 24-word wallet seed is refused with
  certainty. The phrase format itself is unchanged (existing vectors stay valid).
- L-15: the scan works on one snapshot of the key sets and says when a set was added while it ran; a restore always
  says "Scan again".
- L-16: pay links carry the receiver's link in the fragment (`app.html#to=...`), which the browser does not send to the
  web server; old `?to=` links keep working.
- L-14 (accepted, stated here): on a chain without the PQ scheme the page offers no st3 box, so st3 keys are not
  scanned there. An st3 key set rewrapped by hand as an st2 / classic link and paid on such a chain is not found by
  the page; the funds stay derivable from phrase plus wallet with the reference code. The page never produces such a
  link.
- I-6 (accepted): a restore under another account or a wallet that signs the key request differently gives a valid
  but different link; the page warns when the user gives the link or fingerprint to compare, or when this browser
  created other fingerprints.

Not implemented yet: the encrypted backup file and the passphrase or WebAuthn PRF local copy (both need Argon2id /
WebAuthn PRF, not vendored), mode 3b (signature plus passphrase), the 10-word passphrase list and check word, and the
Argon2id / backup-file / local-copy tests of section 8.

## 1. Problem (audit 1295 H-1)

Today (link version st2, `web/stealth-pq.js`) every receiving key comes from one deterministic wallet signature
over a public request (`keyRequestTypedData(account)`):

- spend and view keys (secp256k1): from `r||s`;
- ML-KEM-768 key pair: `keygen(d || z)` with `d = keccak256(r||s || "deepyield-stealth/mlkem-d/v1")`,
  `z = keccak256(r||s || "deepyield-stealth/mlkem-z/v1")`.

The signature is deterministic (RFC 6979). The app asks for it a second time and compares only when no stored
meta-address exists for the account; later sessions compare the result with the stored value (audit 1296 I-3).
So anyone who holds the wallet account's ECDSA private key can recompute `r||s` and with it all three keys. A
future quantum attacker gets that private key from the account's public key (exposed by any transaction it has
sent), then finds and reads every PQ payment to that wallet. ML-KEM is never attacked. The same holds today,
without a quantum computer, for anyone who obtains the key-request signature (for example by phishing).

What holds today, and what the product says (audit 1295 H-1 and 1296 M-2 texts): privacy against an attacker who
starts from the public link and the chain data, for payments made with the quantum-private scheme. Not against one
who targets a known wallet. Not for scheme-1 payments to the same keys. Funds stay under ECDSA.

### 1.1 View tag (audit 1296 M-1, live in st2 code)

Until the 1296 fix the PQ view tag was `s_h[0]`. When a one-time address signs (every withdrawal), its public key is
known, and `s_h = dlog(P_stealth) - dlog(P_spend)` gives a quantum attacker a 1-in-256 test per payment and link
without an ML-KEM break. Since the fix new payments use

```
view tag = keccak256("loophole/pq/v1/tag" || S || ss || keccak256(ct))[0]
```

which is not a function of `s_h`. The receiver accepts the new tag or the old `s_h[0]` (payments made before the
change must still be found; accepting both reveals nothing new). What remains: payments made before the change keep
the old tag on chain, and once withdrawn they keep the 1-in-256 test. The contract does not check the tag, so a payer
on an outdated page can still write the old one. st3 payments are built with the new tag; the st3 scanner still accepts
both (an old-tag payment at an address the receiver controls must not be hidden) and labels old-tag rows as limited
(audit 1298 I-9, L-16).

## 2. Goal

The ML-KEM decapsulation key must contain entropy that does not come from the wallet's ECDSA key, and no copy of that
entropy may be protected only by something the wallet key can reproduce (audit 1296 M-3). Then an attacker who breaks
the wallet key gets at most the signature-derived values, but not `ss`, so cannot compute `s_h`, the view tag, the
stealth address or the note key of an st3 payment.

Side effect: the stealth address private key is `spend + s_h`, and `s_h` needs `ss`. So the wallet-key attacker
can no longer derive the stealth keys either (a stealth address that has sent a transaction still exposes its own
public key, as on every EVM account).

Non-goals: post-quantum control of funds; changing StealthPay v4, the scheme id 0x4C5051, the on-chain blob, the
indexer or the relayer. Payer-side math (`deriveForPaymentPQ`) is unchanged apart from the view-tag label of 1.1,
which st2 already uses.

## 3. Key material

A 32-byte master secret `m` per wallet account (256 bits; ML-KEM-768 targets NIST category 3, so more is not
useful). Derivation (all labels carry a version):

```
d       = keccak256("loophole/st3/mlkem-d" || m || account)
z       = keccak256("loophole/st3/mlkem-z" || m || account)
(kemPub, kemSecret) = ML-KEM-768.KeyGen_internal(d, z)
spend3  = keccak256("loophole/st3/spend" || m || rs) mod n   (0 -> 1)
view3   = keccak256("loophole/st3/view"  || m || rs) mod n   (0 -> 1)
```

`account` (20 bytes) binds the KEM keys to the wallet account, so one phrase restored under two accounts does not
publish the same `kemPub` for both (audit 1298 I-9). `rs` is always the canonical low-s `r||s` (64 bytes) of the key-request signature (audit 1296 I-2), as
`pqKeysFromSignature` already uses for the st2 KEM seed.

st3 has its own spend and view keys (audit 1296 L-13). Reason: with the st2 keys, a scheme-1 payment to the same
receiver (a v1 link, a chain without v4, an old payment) stays linkable through the signature-derived view key, and
anyone can build the receiver's v1 or st2 link from a public st3 link and hand the weaker form to a payer. With
separate keys the st2/v1 links of the same wallet are different keys, and an st3 link is never paid with scheme 1 by
our client (section 6). Someone can still build a classic link by hand from the two public keys of an st3 link; a
payment made that way is found (the scan also tries scheme-1 rows with `view3`), is labelled "classic" and is not
covered by the st3 wording. Spend and view keys for v1/st2 stay as today, so existing links keep working.

Two ways to obtain `m` (the receiver picks one when creating the st3 link):

### 3a. Random seed with a backup (recommended)

- `m = crypto.getRandomValues(32 bytes)` in the browser.
- Backup, shown before the link is shown, at least one of:
  - a 24-word phrase (BIP-39 English word list, encodes exactly `m`; the 8-bit checksum is
    `keccak256("loophole/st3/phrase" || m)[0]`, not BIP-39's, so a wallet seed typed into the restore field fails it,
    audit 1298 I-9), labelled "Loophole
    privacy phrase (not a wallet seed)". The user re-enters the full phrase before the link appears (audit 1296
    L-12; three words prove too little).
    Normative (audit 1302 L-13, 1304 I-5): an `m` with `SHA-256(m)[0] == keccak256("loophole/st3/phrase" || m)[0]`
    (its phrase would also pass the BIP-39 checksum, 1 in 256) is never created: draw `m` again. A phrase that passes
    the BIP-39 checksum is refused at restore. `seed_clash()` in `server/pq_ref.py`; no reference vector clashes.
  - an encrypted backup file (audit 1296 L-12):
    - passphrase: generated by the app, 10 words from a 7776-word list (~129 bits, audit 1298 L-20), shown once and re-entered in
      full. A typed passphrase alone is not accepted.
    - key = `Argon2id(passphrase_bytes, salt16, m=64 MiB, t=3, p=1, len=32, version 0x13)`, `salt16` random.
    - `XChaCha20-Poly1305(key, nonce24 random)` over `m` with
      AAD = `"loophole/st3/backup" || v(1 byte) || account(20 bytes) || salt16`, so a file relabelled to another
      account or version fails the tag.
    - file = `{v:3, kdf:"a2id-m64t3p1", account, salt, nonce, ct}` (JSON). Never sent anywhere. The Argon2id
      parameters come from a fixed table by `v`; a `kdf` value other than that table's entry is refused (audit 1298 I-9).
    - After decrypting, the app shows the fingerprint of the derived link (section 5) so the user can compare it.
- Local copy (audit 1296 M-3). The wallet signature is never the only input to the key that protects it, because
  a copy of the browser profile (malware, backups, a synced profile, a discarded disk) can be taken today and
  opened later by whoever breaks the wallet key. Allowed forms, in order of preference:
  1. WebAuthn PRF: a platform passkey created for this purpose; `K_local = keccak256("loophole/st3/local/prf" ||
     prf(cred, salt = keccak256("loophole/st3/local" || account)))`. The PRF secret stays in the authenticator,
     not in the profile.
  2. Passphrase: `K_local = Argon2id(passphrase, salt16 random stored next to it, m=64 MiB, t=3, p=1, len=32,
     0x13)`; the app asks for it once per session. Generated by the app (10 words, as for the backup file); a typed
     passphrase alone is not accepted (audit 1298 L-20).
  3. No local copy: the app asks for the phrase or the file each session.
  A non-extractable WebCrypto key may be added as an extra layer, but it is not counted as protection against a
  copy of the profile (it is stored in the same profile), so it is never used alone.
  Cipher: XChaCha20-Poly1305, 24-byte random nonce, AAD = `"loophole/st3/local" || v || account(20 bytes)`.
  Stored blob = `{v:1, kdf, salt?, nonce, ct}`. The UI says: "This browser's copy is not a backup."
- Cost: "one signature recovers everything" no longer holds for st3 payments.

### 3b. Wallet signature plus passphrase (no storage)

- `m = keccak256("loophole/st3/pass/a2id-m64t3p1" || Argon2id(passphrase_bytes, salt16, m=64 MiB, t=3, p=1,
  len=32, version 0x13))` with `salt16 = keccak256("loophole/st3/salt" || account || rs)[0:16]` (audit 1296 L-10).
  The signature is inside the memory-hard step, so no table for a target account can be built before the wallet
  key is broken. The parameter-set id is part of the tag, so raising the parameters later is a new set, not a
  silent change of `kemPub`.
- Passphrase bytes: NFKD, lower case, words joined by a single U+0020, no leading or trailing space, UTF-8.
- Passphrase: generated by the app, at least 10 words from a 7776-word list (~129 bits), plus one check word
  (audit 1298 L-21, below). A typed passphrase alone is
  not accepted.
- Recovery: the same wallet signature and the same passphrase, on any device. Nothing to store.
- Strength, stated as it is: 3b is weaker than 3a. `kemPub` is public and deterministic in `m`, so every guess can
  be checked offline with unlimited time once the wallet key is known. Classically 2^129 guesses at 64 MiB each is
  far out of reach. Against a quantum attacker the generic bound is about 2^64.6 Grover iterations of a reversible
  64 MiB Argon2id; we do not estimate that cost. Only the 3a 24-word phrase (256 bits) avoids such a search; the 3a
  backup file and the passphrase form of the local copy rest on a 10-word passphrase too, and whoever holds the file
  or a profile copy can run the same offline search (audit 1298 L-20).
- Check word (audit 1298 L-21): the app appends word number `uint16(keccak256("loophole/st3/check" || account ||
  passphrase_bytes)[0:2]) mod 7776`. Restore refuses a passphrase whose check word does not match, and any word
  that is not on the list, so one wrong word gives an error, not a second, empty key set. (It gives an offline
  attacker nothing: `kemPub` is already a test.) The app also keeps the fingerprints of links it created in local
  storage and compares on restore.

Both modes give the same link format; the mode is not visible on chain or in the link. The UI and section 7
describe them differently.

## 4. Losing the secret loses funds

A payment to an st3 link can only be found and spent with `m` (it sets `kemSecret`, `spend3` and `view3`). Lose the
phrase/file (3a) or the passphrase (3b) and the funds at those stealth addresses are unrecoverable. The UI must say
this in one plain sentence before the link is created, and must not show the link until the backup step (with full
re-entry) is done. There is no server-side recovery and none is planned.

## 5. Link format st3 (also closes L-8)

```
st3:<chain>:<base64url(payload || checksum)>
payload     = 0x03 || spendPub3(33) || viewPub3(33) || kemPub(1184)
checksum    = keccak256("loophole/st3/checksum" || uint8(len(chain)) || utf8(chain) || payload)[0:4]
fingerprint = first 20 hex characters (80 bits, shown in groups of 4) of keccak256("loophole/st3/fp" || payload)
```

The chain name is length-prefixed (audit 1296 I-2).

Parsing rules (all must pass, else "not a valid link"):

1. Strict base64url: canonical encoding only (unused trailing bits must be zero), no padding, exact length.
2. `<chain>` must be a chain the client knows (audit I-8; st2 and v1 now follow the same rule, audit 1296 L-9).
3. Version byte 0x03 and total length 1 + 33 + 33 + 1184 + 4.
4. Checksum matches. A changed character, a truncated or a re-wrapped link is refused before any payment, except
   with probability 2^-32 per altered link (a truncated hash is not a distance code; audit 1296 I-2).
5. spendPub3 and viewPub3 are valid compressed secp256k1 points.
6. FIPS 203 encapsulation-key check on `ek[0:1152]` (the 384·k bytes of the polynomial vector, k = 3): decode the
   12-bit coefficients (ByteDecode12) and require every coefficient < q = 3329, i.e.
   ByteEncode12(ByteDecode12(ek[0:1152])) == ek[0:1152]. The last 32 bytes are `rho` and are not checked. The
   vendored library already does this (`O.subarray(0,384*e.K)` before "wrong publicKey modulus").

The checksum protects against damage, not against replacement: a party that relays the link can hand over another
valid link. The 80-bit fingerprint lets the payer compare with the receiver over another channel; a 32-bit one could
be matched by a search over the attacker's own keys in hours (audit 1298 L-19). The first 8 characters alone are used
only in the restore flow, as a non-adversarial "is this my link" check.

An st3 payload re-wrapped by hand as an st2 link is a valid st2 link without a checksum, and on a classic chain
today's client pays it with scheme 1. Like the hand-built classic link in section 3, such a payment is found, is
labelled "classic" and is not covered by the st3 wording (audit 1298 I-9).

st2 links keep their current parser. They cannot get a checksum without a new version, which is st3. Until then
the client offers the receiver's link through copy buttons and the pay link; the full string is also shown as
selectable text, and the pay field accepts typed or pasted input (audit 1296 I-3), so the payer side keeps the curve
checks and ML-KEM's own modulus check at encapsulation.

## 6. Migration from st2

- Receiver, on "Derive my keys": nothing on chain, in the link or on a server records that an st3 secret exists,
  and a new browser has no local copy. So the page always asks "Restore my quantum-private link" or "Create a new
  one", with the warning that a new one does not find payments to the old one (audit 1296 L-11).
  - Restore 3a: phrase or file. Restore 3b: the passphrase (its own path).
  - If the user has their link or fingerprint, the page compares it with the derived one and says "this
    phrase/passphrase gives a different link" on a mismatch, instead of showing an empty scan.
  - The key set can hold several st3 secrets (one per `m`); scanning tries each. Restoring adds, it does not
    replace.
- The st2 and v1 links remain in a collapsed "older links" box. Next to it, one line: "Payments to your older link
  can be seen by someone who breaks your wallet's key."
- Scanning: KEM secrets of all st3 sets plus the st2 one. A PQ announcement is tried with each (one decapsulation
  per secret, ~0.5 ms each; the view tag depends on `ss`, so it cannot pick the key in advance). Each found row
  records which secret matched; the label follows it (audit 1296 L-13): st3 -> "quantum-private", st2 ->
  "quantum-private (older link: limited protection)", scheme 1 -> no quantum label. v1 rows unchanged.
- Payments already made to an st2 link keep the H-1 exposure (and, before the 1296 change, the old view tag); that
  cannot be changed after the fact.
- Payers: st3 and st2 are both payable on a PQ chain; the pay form says "older link" for st2, as it does for v1, and
  the scheme note is shown under the "to" field and in the confirmation text (audit 1296 L-8).
- Chains: an st3 link is paid only with the PQ scheme. On a chain with `pq: false` the client refuses it ("this link
  needs quantum-private payments, which are not enabled on <chain> yet") and the receive page there does not offer
  st3.
- Indexer, relayer, contract: no change.

## 7. Wording once st3 is live

Mode 3a: "Quantum-private: payments made to this link with the quantum-private scheme (marked so in your list) can't
be linked to you by someone who starts from your link, the chain or your wallet's public key, even with a future
quantum computer, as long as your privacy phrase or backup file, and this browser's unlock (passkey or passphrase),
stay secret. Payments to your older links are not covered. Funds stay under ordinary ECDSA keys."

Mode 3b: the same, with "as long as your passphrase stays secret; this mode is weaker than a privacy phrase, because
someone who breaks your wallet key can try passphrases offline."

Only for chains with `pq: true`. Never "fully quantum secure".

## 8. Tests to write with the implementation

- Vectors: `m` -> (d, z) -> kemPub, spend3, view3, cross-checked with kyber-py in `server/pq_ref.py` ->
  `web/pq_vectors.json`.
- Argon2id known-answer vectors (parameter set a2id-m64t3p1, version 0x13, 32-byte output) against an independent
  implementation; passphrase normalisation (NFKD, case, spaces) vectors.
- Phrase: 24 words <-> `m` round trip; wrong checksum word refused; full re-entry required.
- Backup file: round trip; wrong passphrase refused; tampered ct refused; changed `account`, `v` or `salt` refused
  (AAD); fingerprint shown after decrypting.
- Local copy (M-3 negative test): a key set built from the wallet signature only, plus the IndexedDB blob, cannot
  recover `m`; the blob decrypts only with the PRF output or the passphrase.
- 3b: same signature + passphrase on two runs -> same kemPub; different passphrase -> different kemPub and the
  "different link" message when the user's fingerprint is known; changing `rs` changes the Argon2id salt.
- Several `m` per account: payments to both st3 links found; restore adds a set.
- st3 parser: single-character changes of many random valid links refused (expect no pass in 10^6 trials; the
  guarantee is 2^-32); non-canonical base64url refused; unknown chain refused; same payload under another chain
  refused; kemPub with coefficient 3329 or 4095 at the first and the last position of `ek[0:1152]` refused; a link
  with any `rho` accepted.
- Row labels by matching secret (st3 / st2 / scheme 1).
- Scan: a key set with st3 and st2 KEM secrets finds payments to both links; a wallet-key-only key set (the H-1
  attacker model: signature known, `m` unknown) finds the st2 payments and none of the st3 payments.
- Pay: an st3 link on a `pq: false` chain is refused before any signature.
