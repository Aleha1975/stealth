# Deploy: quantum-private payments on Base (StealthPay v4)

Branch `prod-pq` (worktree `/Users/christinakotrutsa/stealth-prod-pq`). Base: commit `3a4ec93` = production as of 07.12
(web = bba105f + Blueprint link, server = /opt/stealth-rh). Nothing here touches Robinhood Chain: RH stays on v3 with `pq: false`.

What changes in production:

| where | change |
|---|---|
| web (`/var/www/stealth-zec/`) | new `stealth-pq.js`, `vendor/pq.js` (+2 licenses, SHA256SUMS lines); `app.js`/`app.html`: v2 link shown (v1 under "Older short link"), note field, scan/withdraw/resume handle both schemes; `chains.js`: `base.stealthPay` = v4 `0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf`, `base.pq: true`, `rh.pq: false`; `index.html`: roadmap lines |
| `/opt/stealth-base/stealth_indexer.py` | accepts scheme 0x4C5051 (5001297) only from our StealthPay addresses, v4 length rule; `STEALTHPAY` may be a comma list |
| `/opt/stealth-base/relayer.mjs` | accepts the PQ blob in `/relay/pay`; pays through the FIRST `STEALTHPAY` address; also the audit 1171 I-3 log line the RH copy already has |
| `/opt/stealth-base/base.env` | `STEALTHPAY` becomes `<v4>,<v3>` |
| unchanged (round 1 only; rounds 3 and 4 change `chains.json` and nginx, see below) | `relay-util.mjs`, `chains.json`, nginx, units, RH files, `STEALTH_START_BLOCK` (no reindex) |

Units (read from the server): `stealth-indexer-base.service`, `stealth-relayer-base.service` (both `User=stealth`,
`WorkingDirectory=/opt/stealth-base`, `EnvironmentFile=/opt/stealth-base/base.env`). Web: nginx static, no restart.

## 0. Before (all read-only)

```bash
# Mac
cd /Users/christinakotrutsa/stealth-prod-pq
git status --short                      # must be empty (ops/deploy_prod.sh refuses a dirty web/)
git log --oneline -1                    # the commit that will be the ?v= of the deploy
(cd web/vendor/webzjs && shasum -a 256 -c --quiet SHA256SUMS) && (cd web/vendor && shasum -a 256 -c --quiet SHA256SUMS) && echo vendor ok
cast call 0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf "PQ_SCHEME_ID()(uint256)" --rpc-url https://base-rpc.publicnode.com   # 5001297

# PQ announcements since the v4 deploy block. MUST be 0 right before the indexer restart: the running (old) indexer drops
# scheme 5001297 and moves its head past them (if not 0, see "Rewind" at the end). On 07.12 it was 0.
cast logs --from-block 67193026 --to-block latest --address 0x55649E01B5Df198D18D95b5cc5051630cfD45564 \
  "Announcement(uint256 indexed,address indexed,address indexed,bytes,bytes)" 0x4c5051 --rpc-url https://base-rpc.publicnode.com --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))'

# Server
ssh root@46.224.154.72 '
  systemctl is-active stealth-indexer-base stealth-relayer-base
  curl -s 127.0.0.1:3893/stealth-api/head; echo
  curl -s 127.0.0.1:3894/stealth-api/relay/stats | python3 -c "import json,sys; d=json.load(sys.stdin); print(d[\"stealthpay\"], d[\"pay_enabled\"])"
  sha256sum /opt/stealth-base/relay-util.mjs /opt/stealth-base/chains.json'
# relay-util.mjs / chains.json hashes must equal server/relay-util.mjs and server/chains.json of the branch (they are not shipped):
shasum -a 256 server/relay-util.mjs server/chains.json
```

Write down `count` and `head` from `/head` (the restart must not lower `count`).

## 1. Backups (server)

```bash
ssh root@46.224.154.72 '
  set -e; TS=$(date -u +%Y%m%d-%H%M%S); B=/var/backups/stealth-pq-$TS; mkdir -p $B; echo $TS > /root/pq_port_scratch/TS
  cp -p /opt/stealth-base/stealth_indexer.py /opt/stealth-base/relayer.mjs /opt/stealth-base/relay-util.mjs /opt/stealth-base/chains.json $B/
  cp -p /opt/stealth-base/base.env /opt/stealth-base/base.env.bak-$TS                     # same convention as base.env.bak-20261202-104351; stays stealth:stealth 600
  python3 -c "import sqlite3; s=sqlite3.connect(\"file:/opt/stealth-base/data/announcements.db?mode=ro\", uri=True); d=sqlite3.connect(\"$B/announcements.db\"); s.backup(d); d.close()"
  tar -C /var/www -czf $B/stealth-zec-web.tgz --exclude="vendor/webzjs" stealth-zec        # the wasm is not touched by the deploy
  ls -la $B'
```

## 2. Server files for Base (staged, checked, then installed)

```bash
cd /Users/christinakotrutsa/stealth-prod-pq
scp server/stealth_indexer.py server/relayer.mjs root@46.224.154.72:/root/pq_port_scratch/
ssh root@46.224.154.72 '
  set -e; cd /root/pq_port_scratch
  python3 -c "import ast; ast.parse(open(\"stealth_indexer.py\").read())" && node --check relayer.mjs && echo syntax ok
  sha256sum stealth_indexer.py relayer.mjs'
shasum -a 256 server/stealth_indexer.py server/relayer.mjs        # must match the two lines above
ssh root@46.224.154.72 '
  install -o root -g root -m 644 /root/pq_port_scratch/stealth_indexer.py /opt/stealth-base/stealth_indexer.py
  install -o root -g root -m 644 /root/pq_port_scratch/relayer.mjs       /opt/stealth-base/relayer.mjs'
```

The running processes keep the old code until their restart (step 4).

## 3. Env change (`/opt/stealth-base/base.env`)

Only one line changes; every other name stays as it is (`STEALTHPAY_LEGACY` keeps v2, `STEALTH_START_BLOCK` unchanged):

```
STEALTHPAY=0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf,0xC07f54984AbDa1EF76DaB6F602270B76a04E916d
```

(v4 first: the relayer pays only through the first address; the indexer counts every later one like `STEALTHPAY_LEGACY`.)
In-place rewrite that keeps owner, mode and inode, prints counts only:

```bash
ssh root@46.224.154.72 'python3 - <<"EOF"
p = "/opt/stealth-base/base.env"; lines = open(p).read().splitlines(True)
assert sum(l.startswith("STEALTHPAY=") for l in lines) == 1, "expected exactly one STEALTHPAY= line"
new = "STEALTHPAY=0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf,0xC07f54984AbDa1EF76DaB6F602270B76a04E916d\n"
out = "".join(new if l.startswith("STEALTHPAY=") else l for l in lines)
f = open(p, "r+"); f.seek(0); f.write(out); f.truncate(); f.close(); print("rewritten")
EOF
grep -c "^STEALTHPAY=0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf,0xC07f54984AbDa1EF76DaB6F602270B76a04E916d$" /opt/stealth-base/base.env   # 1
grep -c "^STEALTHPAY_LEGACY=" /opt/stealth-base/base.env                                                                                # 1
stat -c "%U:%G %a" /opt/stealth-base/base.env                                                                                          # stealth:stealth 600'
```

## 4. Restart order

1. Indexer first (rows of both schemes, `/known` for v4 payments):

   ```bash
   ssh root@46.224.154.72 'systemctl restart stealth-indexer-base; sleep 5; systemctl is-active stealth-indexer-base
     journalctl -u stealth-indexer-base -n 5 --no-pager | grep "stealth indexer"   # ... stealthpay 0x110d64f51ba58ea3d8b32a7c104df12dbe6ebecf legacy 0xc07f54984abda1ef76dab6f602270b76a04e916d,0xc1b372731c1ee68ee89f212a05cb8ac9a7929f76
     curl -s 127.0.0.1:3893/stealth-api/head; echo'   # head moves on, count >= the value from step 0, lag small
   ```

2. Relayer:

   ```bash
   ssh root@46.224.154.72 'systemctl restart stealth-relayer-base; sleep 3; systemctl is-active stealth-relayer-base
     curl -s 127.0.0.1:3894/stealth-api/relay/stats | python3 -c "import json,sys; d=json.load(sys.stdin); print(d[\"stealthpay\"], d[\"pay_enabled\"])"'   # 0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf True
   ```

3. Web, right after the relayer (between 2 and 3 the OLD page refuses Base gasless payments by itself, "The relayer serves a
   different StealthPay contract; refusing." Nothing is signed, nothing moves; withdrawals are not affected):

   ```bash
   cd /Users/christinakotrutsa/stealth-prod-pq
   PROD_FEE_ON=1 ops/deploy_prod.sh          # PROD_FEE_ON=1 keeps the live value (service fee ON, loop_hole.near); without it the script turns the fee OFF
   ```

   The script checks vendor hashes, excludes blueprint/selftest/test vectors, adds `?v=<commit>`, rsyncs without `--delete`.

4. Optional, lab (selftest with the PQ vectors): `ops/deploy_lab.sh` (to `/var/www/stealth-zec/lab/`). Note: the repo's
   `index.html` carries the prod Blueprint nav link `./lab/blueprint/`; on the lab copy that link points to `lab/lab/blueprint/` (404).

RH units are not restarted. The watchdog (`stealth-watch.timer`) keeps running.

## 5. Smoke checks

```bash
A=https://app.deepyield.ai
curl -s $A/stealth-api/base/relay/stats | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["stealthpay"], d["pay_enabled"], d["pay_fee"])'   # v4, True, fee as before
curl -s $A/stealth-api/base/head; echo                       # lag small, count >= before
curl -s $A/stealth-api/rh/relay/stats | python3 -c 'import json,sys; print(json.load(sys.stdin)["stealthpay"])'   # RH unchanged: 0x6f48…8ac7
V=$(curl -s $A/stealth-zec/app.html | grep -o 'app.js?v=[0-9a-f]*' | cut -d= -f2); echo "v=$V"            # = git rev-parse --short HEAD
curl -s "$A/stealth-zec/chains.js?v=$V" | grep -c '0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf'             # 1
curl -s "$A/stealth-zec/chains.js?v=$V" | grep -c '^    pq: true,'                                          # 1 (base only; the other 3 matches of 'pq: true' are comments)
curl -s "$A/stealth-zec/chains.js?v=$V" | grep -c 'appFeeRecipient: "loop_hole.near"'                       # 1 (fee unchanged)
curl -s "$A/stealth-zec/vendor/pq.js" | shasum -a 256                                                       # 22c588c64d2f407f01ad1b0c8b24f26cf8ed4462a85fd31703dfb637e2e97857
curl -s -o /dev/null -w '%{http_code}\n' "$A/stealth-zec/stealth-pq.js?v=$V"                                # 200
curl -s -o /dev/null -w '%{http_code}\n' "$A/stealth-zec/pq_vectors.json"                                   # 404 (lab only)
```

In a browser (no money): `https://app.deepyield.ai/stealth-zec/app.html?chain=base` → Derive my keys → meta-address starts with
`st2:base:`, "Older short link (v1)" shows `st:base:0x…`; Pay tab has the note field; Scan lists old payments as before.
Lab selftest (if deployed): `https://app.deepyield.ai/stealth-zec/lab/selftest.html` → `RESULT PASS 82 checks ok … + pq 5`.
A live test payment (e.g. 1 USDC to your own v2 link with a note, then Scan: "quantum-private · …" and "Note: …", Withdraw
Standard) moves money: owner's call.

Watch for 15 min: `journalctl -u stealth-indexer-base -u stealth-relayer-base -f` (no `ALERT`, no restarts).

## 6. Rollback

```bash
ssh root@46.224.154.72 '
  set -e; TS=$(cat /root/pq_port_scratch/TS); B=/var/backups/stealth-pq-$TS
  install -o root -g root -m 644 $B/stealth_indexer.py /opt/stealth-base/stealth_indexer.py
  install -o root -g root -m 644 $B/relayer.mjs       /opt/stealth-base/relayer.mjs
  cp -p /opt/stealth-base/base.env.bak-$TS /opt/stealth-base/base.env
  systemctl restart stealth-indexer-base; sleep 5; systemctl restart stealth-relayer-base
  tar -C /var/www -xzf $B/stealth-zec-web.tgz          # web back to the previous files (overwrites; the new files stay, unreferenced)
  rm -f /var/www/stealth-zec/stealth-pq.js /var/www/stealth-zec/vendor/pq.js /var/www/stealth-zec/vendor/LICENSE-noble-post-quantum /var/www/stealth-zec/vendor/LICENSE-noble-ciphers
  systemctl is-active stealth-indexer-base stealth-relayer-base'
```

Order: server and web together (the old page needs `stealthpay` = v3 from the relayer). Quantum-private payments made before
the rollback stay safe on chain at their stealth addresses; the old page does not show them (it only reads scheme 1).
Rolling forward again shows them only if the indexer still has their rows: if PQ payments happened, check after the
roll-forward that `/announcements` holds them, else use the rewind below.

## Rewind (only if a PQ announcement was dropped by an old indexer)

The indexer reads every Announcer event from its head on; nothing older is re-read by itself. To pick up PQ rows below the head:

```bash
ssh root@46.224.154.72 '
  set -e; FIRST=67193026                                  # first block to re-read (v4 deploy block, or the first PQ payment block)
  H=$(curl -s 127.0.0.1:3893/stealth-api/head | python3 -c "import json,sys; print(json.load(sys.stdin)[\"head\"])"); N=$((H - FIRST + 1)); echo "head $H rewind $N"
  systemctl stop stealth-indexer-base                     # MUST be stopped: the loop would overwrite the head otherwise
  systemd-run --wait --pipe --uid=stealth --gid=stealth -p WorkingDirectory=/opt/stealth-base -p EnvironmentFile=/opt/stealth-base/base.env \
    /usr/bin/python3 /opt/stealth-base/stealth_indexer.py --rewind $N      # same env file as the unit, values never printed
  systemctl start stealth-indexer-base'
```

Rows above stay; the re-read only inserts what is missing; `/known` stays closed until that pass completes.

## Round 2 (audit 1295 fixes): what changes on the next deploy

Files: `server/stealth_indexer.py`, `server/relayer.mjs`, `server/chains.json` (Base gets `"l1_fee_oracle"`), web
`app.html`, `app.js`, `chains.js`, `stealth-pq.js` (comment only), `index.html`, `blueprint/index.html`. No contract change.

- Indexer: `/announcements` is cut at ~1.5 MB (`STEALTH_ANN_MAX_BODY`, bytes) and at most 4 uncached builds run at once
  (`STEALTH_ANN_MAX_INFLIGHT`, 503 + Retry-After above it). Defaults need no env change. The new web scan pages until
  an empty answer and retries a 503; the old page (`abe8b60`) has no retry and fails a scan on the first busy answer
  (audit 1296 I-3), so ship web and indexer together.
- Relayer: on Base the L1 data fee is read from the GasPriceOracle (`0x42..0F`, from chains.json; override
  `STEALTH_RELAY_L1_ORACLE`; since round 3 only "off" disables it) and counted in the estimate, the daily budget and the receipt.
  Ceilings as of round 3 (audit 1298 L-22, the round-2 formulas are gone): price ceiling `STEALTH_RELAY_MAX_FEE_WEI`, default
  budget / 4 / 250000 (Base 0.0002 ETH/day -> 2e8 wei = 0.2 gwei); per-transaction cost ceiling (L2 + L1)
  `STEALTH_RELAY_MAX_TX_COST_WEI`, default budget / 4 (Base 5e13 wei), independent of the price ceiling; no max().
  Smoke check: one gasless PQ payment, then `/relay/stats` `gas_spent_today_eth` includes the L1 fee shown on Basescan.
- Check that `STEALTH_RELAY_PAY_FEE` (USDC) still covers L2 gas + L1 fee of a PQ payment at today's prices.

## Round 3 (audit 1296 fixes): what changes on the next deploy

Files: `server/stealth_indexer.py`, `server/relayer.mjs`, `server/chains.json` (must carry Base `"l1_fee_oracle"`),
`server/deploy/stealth-base.conf` and `stealth-rh.conf` (the `/announcements` location only), web `app.html`, `app.js`,
`chains.js`, `chain-read.js`, `relay-post.js`, `stealth-pq.js`, `selftest.js`, `pq_vectors.json` (lab), `index.html`,
`blueprint/index.html`. No contract change.

Install and check `chains.json` (audit 1296 L-3; the round-1 table above lists it as unchanged, which no longer holds):

```bash
scp server/chains.json root@46.224.154.72:/opt/stealth-base/chains.json.new
ssh root@46.224.154.72 'cd /opt/stealth-base && mv chains.json chains.json.bak-$(date -u +%Y%m%d) && mv chains.json.new chains.json && chown stealth: chains.json && sha256sum chains.json'
shasum -a 256 server/chains.json                       # must equal the server line above
ssh root@46.224.154.72 'grep -c l1_fee_oracle /opt/stealth-base/chains.json; grep -n STEALTH_RELAY_L1_ORACLE /opt/stealth-base/base.env || echo "no override"'
# pass: the first number is 1 AND the second command prints "no override" (any STEALTH_RELAY_L1_ORACLE line, "=off" included, must be removed first)
```

Order (audit 1298 L-22): this chains.json install and the nginx step below come BEFORE the relayer and indexer restarts
of section 4; the relayer exits at start on Base without the oracle.

After the relayer restart the journal must show (this replaces the round-2 smoke check, which passed with the oracle off):

```bash
ssh root@46.224.154.72 'journalctl -u stealth-relayer-base -n 50 --no-pager | grep -E "fee ceilings:|L1 fee oracle"'
# expect: "fee ceilings: price 200000000 wei/gas; per-transaction cost 50000000000000 wei; L1 fee oracle 0x4200...000F"
#         "L1 fee oracle 0x4200...000F ok, sample fee <non-zero> wei"
```

nginx: copy the `/announcements` location of `server/deploy/stealth-base.conf` (and of `stealth-rh.conf` for RH),
`nginx -t`, reload. Check nginx itself, not the indexer's answer (audit 1298 L-1):
`ssh root@46.224.154.72 'nginx -T 2>/dev/null | grep -c "X-St-Client \$st_ipkey"'` -> 2 (Base and RH locations).
After the indexer restart and one scan: `journalctl -u stealth-indexer-base --since "-10 min" | grep -c "without X-St-Client"` -> 0.

Indexer: no env change needed (defaults STEALTH_ANN_WAIT=3, STEALTH_ANN_QUEUE=32, STEALTH_ANN_PER_CLIENT=2).

## Round 4 (audit 1298 fixes): what changes on the next deploy

Files: `server/relayer.mjs`, `server/stealth_indexer.py`, `server/deploy/stealth-base.conf` and `stealth-rh.conf`
(`/announcements` location: `proxy_cache_use_stale` removed), web `app.js`, `relay-post.js`, `private-withdraw.js`,
`zec-hop.js`, `index.html`, `chains.js`, `stealth-pq.js` (comment), `blueprint/index.html`. No contract change, no env change.

Order: nginx location (then the `nginx -T` check above), then indexer and relayer restarts (section 4), then web.

- Relayer state file gains `wd` (free-withdrawal reserves of the day); an older file loads with 0. A malformed
  `STEALTH_RELAY_GAS_BUDGET_WEI` now stops the start with a message (digits only).
- Free withdrawals use at most half of the daily budget; a withdrawal to the signing address itself is refused.
- Indexer: `/announcements` keys clients by IPv4 address or IPv6 /48; non-canonical requests get one build slot of
  their own. No env change.

Rollback for rounds 3 and 4: restore the previous `relayer.mjs`, `stealth_indexer.py`, web files and the previous
`/announcements` nginx location from the backups of section 1 (`*.bak-<date>`), `nginx -t`, reload, restart both
services. The relayer state file stays compatible both ways (an unknown `wd` field is ignored by older code).
