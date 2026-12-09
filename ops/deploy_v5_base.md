# Cutover: StealthPay v5 on Base (production)

NOT EXECUTED. Every step below is for the operator. Base only: Robinhood Chain stays on v3 (the deploy script and
`ops/deploy_v5.sh` refuse chain 4663 until the USDG fork test passes).

What changes:

| where | change |
|---|---|
| Base mainnet | new contract StealthPay v5, constructor `(announcer 0x55649E01B5Df198D18D95b5cc5051630cfD45564, token USDC 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913)`. The announcer is the one v4 `0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf` uses (`ANNOUNCER()` read on Base 09.12). |
| `/opt/stealth-base/stealth_indexer.py`, `relayer.mjs`, `chains.json` | code of branch `v5-st3` (served-contract guard, v5 payer rule, relayer pause and v5 identity probe) |
| `/opt/stealth-base/base.env` | `+STEALTHPAY_V5=<v5>`; `STEALTHPAY=<v4>,<v3>` unchanged; for one start `STEALTH_NEW_PAY_FROM_BLOCK`; for 15 min `STEALTH_PAY_PAUSE=1` |
| web `/var/www/stealth-zec/` | branch `prod-v5` = `prod-pq` + `v5-st3`, `web/chains.js` `base.stealthPayV5 = <v5>` |

Rehearsal (09.12, anvil fork of Base at block 68186076, this exact wrapper and env file, nothing sent to mainnet):
deployer `0x77A3C153278Ee8de606410564524F345a2377f00` (nonce 4, no code, 0.000477 ETH), v5 at
`0xB26ADed92197dF57A435cF1122e26E2317719D41` (the mainnet address while the deployer nonce stays 4), gas used 1,177,173;
at 0.0159 gwei plus an L1 data fee of at most 0.0000019 ETH: about 0.000021 ETH (forge's padded estimate 0.000041 ETH).
`VERSION()` 5, `TOKEN()` USDC, `ANNOUNCER()` 0x5564…5564. The live smoke script then passed on the same fork with a
local relayer and indexer (pay 0.15 USDC gasless to an st3 link, row verified with the payer, note decrypted, `/known`
true, gasless withdraw mined; PQ `payWithAuthorization` 227,204 gas).

Units: `stealth-indexer-base.service`, `stealth-relayer-base.service` (`User=stealth`, `WorkingDirectory=/opt/stealth-base`,
`EnvironmentFile=/opt/stealth-base/base.env`). Ports: indexer 3893, relayer 3894. Times below are London time.

## 0. Before (read-only)

```bash
cd /Users/christinakotrutsa/stealth/.claude/worktrees/agent-a0e782b3ac645d590      # or any checkout of v5-st3
git log --oneline -1                                                              # the code commit the audit cleared (or a descendant with docs only)
cast code 0x77A3C153278Ee8de606410564524F345a2377f00 --rpc-url https://mainnet.base.org        # 0x (no EIP-7702 delegation)
cast nonce 0x77A3C153278Ee8de606410564524F345a2377f00 --rpc-url https://mainnet.base.org       # 4 -> the address 0xB26A...9D41
cast balance 0x77A3C153278Ee8de606410564524F345a2377f00 --ether --rpc-url https://mainnet.base.org   # >= 0.0001
ls broadcast/DeployStealthPayV5.s.sol/8453/ 2>/dev/null                           # must not exist (the wrapper refuses a broadcast while it does)
ssh root@46.224.154.72 '
  systemctl is-active stealth-indexer-base stealth-relayer-base
  curl -s 127.0.0.1:3893/stealth-api/head; echo
  curl -s 127.0.0.1:3894/stealth-api/relay/stats | python3 -c "import json,sys; d=json.load(sys.stdin); print(d[\"stealthpay\"], d[\"pay_enabled\"], d.get(\"stealthpay_version\"))"'
```

Write down `head` and `count` (the restarts must not lower `count`).

## 1. Simulate, then deploy the contract (Mac)

The wrapper reads `DEPLOYER_KEY`, `ANNOUNCER`, `TOKEN`, `EXPECT_CHAIN_ID` from the file and prints none of them; the key goes
to forge as `--private-key` (it is in forge's argument list for the run, on this Mac only) and never stays in the environment.

```bash
cd /Users/christinakotrutsa/stealth/.claude/worktrees/agent-a0e782b3ac645d590
ops/deploy_v5.sh ~/.stealth/deployer.base.env simulate
#   deploy_v5: mode simulate, chain 8453, deployer 0x77A3...7f00, rpc https://mainnet.base.org
#   SIMULATION, would deploy at 0xB26ADed92197dF57A435cF1122e26E2317719D41   (another address = the nonce moved: stop and check)
V5_DEPLOY_CONFIRM=deploy-v5-8453 ops/deploy_v5.sh ~/.stealth/deployer.base.env broadcast
python3 -c "import json; r=json.load(open('broadcast/DeployStealthPayV5.s.sol/8453/run-latest.json'))['receipts'][0]; print(r['contractAddress'], int(r['blockNumber'],16), r['status'])"
#   -> V5 address, DEPLOY BLOCK, 0x1
```

Never `--resume` by hand: if the broadcast stalls, `V5_DEPLOY_CONFIRM=deploy-v5-8453 ops/deploy_v5.sh ~/.stealth/deployer.base.env resume`
(the wrapper refuses it without the phrase), then step 2 again.

```bash
export V5=<contract address>  DEPLOY_BLOCK=<block>
```

## 2. On-chain checks (mandatory before any config change)

```bash
R=https://mainnet.base.org
cast code $V5 --rpc-url $R | wc -c                                   # > 2
cast call $V5 "VERSION()(uint256)" --rpc-url $R                      # 5
cast call $V5 "TOKEN()(address)" --rpc-url $R                        # 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
cast call $V5 "ANNOUNCER()(address)" --rpc-url $R                    # 0x55649E01B5Df198D18D95b5cc5051630cfD45564
cast call $V5 "PQ_SCHEME_ID()(uint256)" --rpc-url $R                 # 5001297
forge verify-contract $V5 src/StealthPayV5.sol:StealthPayV5 --chain 8453 --verifier sourcify \
  --constructor-args $(cast abi-encode "constructor(address,address)" 0x55649E01B5Df198D18D95b5cc5051630cfD45564 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913) --watch
curl -s "https://sourcify.dev/server/v2/contract/8453/$V5" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("match"))'   # exact_match
# no announcement through v5 yet (nobody but us knows the address); if not 0, step 4c re-reads them:
cast logs --from-block $DEPLOY_BLOCK --to-block latest --address 0x55649E01B5Df198D18D95b5cc5051630cfD45564 \
  "Announcement(uint256 indexed,address indexed,address indexed,bytes,bytes)" --rpc-url $R --json \
  | python3 -c "import json,sys,os; v=os.environ['V5'].lower(); print(sum(1 for l in json.load(sys.stdin) if l['topics'][3][-40:]==v[2:]))"
```

Any mismatch: stop here. Nothing is configured yet; the contract has no owner and no funds, it can simply be left unused.

## 3. Server: backups and code (stays inactive until the restarts)

```bash
ssh root@46.224.154.72 '
  set -e; TS=$(date -u +%Y%m%d-%H%M%S); B=/var/backups/stealth-v5-$TS; mkdir -p $B /root/v5_scratch; echo $TS > /root/v5_scratch/TS
  cp -p /opt/stealth-base/stealth_indexer.py /opt/stealth-base/relayer.mjs /opt/stealth-base/relay-util.mjs /opt/stealth-base/chains.json $B/
  cp -p /opt/stealth-base/base.env /opt/stealth-base/base.env.bak-$TS
  python3 -c "import sqlite3; s=sqlite3.connect(\"file:/opt/stealth-base/data/announcements.db?mode=ro\", uri=True); d=sqlite3.connect(\"$B/announcements.db\"); s.backup(d); d.close()"
  tar -C /var/www -czf $B/stealth-zec-web.tgz --exclude="vendor/webzjs" stealth-zec
  ls -la $B'
scp server/stealth_indexer.py server/relayer.mjs server/chains.json root@46.224.154.72:/root/v5_scratch/
ssh root@46.224.154.72 'cd /root/v5_scratch && python3 -c "import ast; ast.parse(open(\"stealth_indexer.py\").read())" && node --check relayer.mjs && sha256sum stealth_indexer.py relayer.mjs chains.json
  sha256sum /opt/stealth-base/relay-util.mjs'
shasum -a 256 server/stealth_indexer.py server/relayer.mjs server/chains.json server/relay-util.mjs      # all four must match the server lines
ssh root@46.224.154.72 '
  install -o root -g root -m 644 /root/v5_scratch/stealth_indexer.py /opt/stealth-base/stealth_indexer.py
  install -o root -g root -m 644 /root/v5_scratch/relayer.mjs       /opt/stealth-base/relayer.mjs
  install -o stealth -g stealth -m 644 /root/v5_scratch/chains.json /opt/stealth-base/chains.json'
```

## 4. Server: env and restarts, in this order (docs/stealthpay-v5.md section 8)

Env edits keep owner, mode and inode and print counts only (the file holds keys):

```bash
# helper: set or delete NAME in base.env. Usage: envset NAME VALUE | envset NAME --delete
envset() { ssh root@46.224.154.72 "python3 - '$1' '$2' <<'EOF'
import sys; p = '/opt/stealth-base/base.env'; k, v = sys.argv[1], sys.argv[2]
L = [l for l in open(p).read().splitlines(True) if not l.startswith(k + '=')]
if v != '--delete': L.append(k + '=' + v + '\n')
f = open(p, 'r+'); f.seek(0); f.write(''.join(L)); f.truncate(); f.close()
print(k, 'set' if v != '--delete' else 'deleted', sum(l.startswith(k + '=') for l in L))
EOF
stat -c '%U:%G %a' /opt/stealth-base/base.env"; }
```

a. Pause gasless payments and point the relayer at v5 (paused, it sends nothing; the v5 identity probe runs at the
reopen restart in step e, not while paused):

```bash
envset STEALTH_PAY_PAUSE 1
envset STEALTHPAY_V5 $V5
ssh root@46.224.154.72 'systemctl restart stealth-relayer-base; sleep 8; systemctl is-active stealth-relayer-base
  journalctl -u stealth-relayer-base -n 30 --no-pager | grep -E "pay contract|ALERT|WARN"
  curl -s 127.0.0.1:3894/stealth-api/relay/stats | python3 -c "import json,sys; d=json.load(sys.stdin); print(d[\"stealthpay\"], d[\"stealthpay_version\"], d[\"pay_enabled\"], d[\"pay_paused\"])"'
#   "pay contract <V5> StealthPay v5 from env STEALTHPAY_V5 previous 0x110D...,0xC07f..."
#   stats: <V5> 5 False "payments are paused by the operator"
date      # T0: the pause starts. The live page now offers no gasless payment (pay_enabled false); withdrawals continue.
```

b. Indexer, first: old rows' payers (once), then v5 from its deploy block:

```bash
ssh root@46.224.154.72 '
  systemctl stop stealth-indexer-base
  systemd-run --wait --pipe --uid=stealth --gid=stealth -p WorkingDirectory=/opt/stealth-base -p EnvironmentFile=/opt/stealth-base/base.env \
    /usr/bin/python3 /opt/stealth-base/stealth_indexer.py --refill-payers           # "refill-payers: checked N changed M", pages rewritten'
```

c. The production database predates the guard: the first new-code start (the `--refill-payers` run in b) records the
configured set, v5 included, as it is and does not read `STEALTH_NEW_PAY_FROM_BLOCK` (audit 1305 L-8). So re-read from the
deploy block explicitly (service still stopped):

```bash
ssh root@46.224.154.72 DEPLOY_BLOCK=$DEPLOY_BLOCK bash -s <<'EOF'
  set -e; DB=/opt/stealth-base/data/announcements.db
  meta() { python3 - "$1" <<'PY'
import sqlite3, sys; r = sqlite3.connect("file:/opt/stealth-base/data/announcements.db?mode=ro", uri=True).execute("SELECT v FROM meta WHERE k=?", (sys.argv[1],)).fetchone(); print(r[0] if r else "-")
PY
  }
  H=$(meta head); N=$((H - DEPLOY_BLOCK + 1)); echo "head $H rewind $N"
  systemd-run --wait --pipe --uid=stealth --gid=stealth -p WorkingDirectory=/opt/stealth-base -p EnvironmentFile=/opt/stealth-base/base.env \
    /usr/bin/python3 /opt/stealth-base/stealth_indexer.py --rewind $N
  systemctl start stealth-indexer-base; sleep 8; systemctl is-active stealth-indexer-base
  journalctl -u stealth-indexer-base -n 30 --no-pager | grep -E 'stealth indexer|ALERT|pages rewritten' || true
  echo "pay_contracts $(meta pay_contracts)"       # v4, v3, v2 and v5 (lowercase)
  curl -s 127.0.0.1:3893/stealth-api/head; echo
EOF
#   start line: "... stealthpay <v5 lowercase> legacy 0x110d...,0xc07f...,0xc1b3..."; head advances, count >= step 0
#   (if the database already had the key, a start without STEALTH_NEW_PAY_FROM_BLOCK is refused with "new to this database":
#    then envset STEALTH_NEW_PAY_FROM_BLOCK $DEPLOY_BLOCK, start, check the "re-reading from block" ALERT, envset STEALTH_NEW_PAY_FROM_BLOCK --delete)
```

`/known` stays closed until the re-read reaches the head (a few hundred blocks: about a minute).

d. Web (still paused relayer). Build the production branch and deploy:

```bash
cd /Users/christinakotrutsa/stealth-prod-pq            # prod worktree
git fetch origin && git checkout -b prod-v5 origin/prod-pq && git merge --no-ff origin/v5-st3      # resolve conflicts, if any, in favour of v5-st3 for server/ and web/app.js, chains.js, chain-read.js, stealth-pq.js, pay-auth.js
python3 - "$V5" <<'EOF'
import sys, re; p = "web/chains.js"; s = open(p).read(); v5 = sys.argv[1]
assert re.fullmatch(r"0x[0-9a-fA-F]{40}", v5)
old = '    stealthPayV5: "",                                    // StealthPay v5: empty until deployed (see the header)'
assert s.count(old) == 1, "base stealthPayV5 line not found"
s = s.replace(old, '    stealthPayV5: "' + v5 + '",      // StealthPay v5 on Base (ops/deploy_v5_base.md)'); open(p, "w").write(s); print("set")
EOF
git diff --stat; node server/test_web_units.mjs | tail -1                                      # all passed
git commit -am "web: Base pays through StealthPay v5 $V5" && git push origin prod-v5
PROD_FEE_ON=1 ops/deploy_prod.sh
A=https://app.deepyield.ai; V=$(curl -s $A/stealth-zec/app.html | grep -o 'app.js?v=[0-9a-f]*' | cut -d= -f2); echo v=$V   # = git rev-parse --short HEAD
curl -s "$A/stealth-zec/chains.js?v=$V" | grep -c "$V5"                                        # 1
```

Between d and e the new page refuses gasless payments by itself (`pay_enabled` false); the old cached page refuses too
(the relayer's `stealthpay` is v5, not v4).

e. At T0 + 15 minutes (no v4 signature of the old page is still valid), reopen payments:

```bash
envset STEALTH_PAY_PAUSE --delete
ssh root@46.224.154.72 'systemctl restart stealth-relayer-base; sleep 8
  journalctl -u stealth-relayer-base -n 30 --no-pager | grep -E "pay contract|ALERT|WARN"
  curl -s 127.0.0.1:3894/stealth-api/relay/stats | python3 -c "import json,sys; d=json.load(sys.stdin); print(d[\"stealthpay\"], d[\"stealthpay_version\"], d[\"pay_enabled\"], d[\"pay_paused\"])"'
#   <V5> 5 True None. The probe ran at this start: a line "WARN pay contract identity not confirmed" or
#   "ALERT payments are paused: the configured StealthPay v5 ..." means stop and roll back (section 6).
```

## 5. Live smoke test (moves 0.15 USDC; owner's call)

The payer key file needs `0.15` USDC on Base (0.10 to the receiver + the 0.05 relayer fee), no ETH, and no EIP-7702
delegation (`cast code <payer>` = `0x`; USDC checks a payer with code through ERC-1271 and the relayer refuses such a
payment before sending). The deployer holds 0 USDC on 09.12: fund it first, or point `KEY_FILE` at another throwaway file.

```bash
cd /Users/christinakotrutsa/stealth-prod-pq/        # prod-v5 (server/node_modules present)
KEY_FILE=~/.stealth/deployer.base.env V5=$V5 WITHDRAW_TO=<an address of yours, not the payer> node ops/live_v5_smoke.mjs
#   0 relayer ... version 5 pay_enabled true pay_fee 50000
#   1 st3 link st3:base:…  fingerprint xxxx xxxx xxxx xxxx xxxx
#   2 pay tx 0x… success … ; stealth balance 100000 (= amount - fee)
#   3 indexer row scheme 5001297 verified 1 payer <payer> (= payer); found … note "…" (matches); known true
#   4 withdraw tx 0x… success stealth left 0
#   RESULT PASS
```

Then in a browser (no money): `https://app.deepyield.ai/stealth-zec/app.html?chain=base` → the Pay tab names StealthPay v5 nowhere
by text, but a gasless payment shows the usual confirmation; `Derive my keys` → the st3 link and fingerprint appear as before.
Watch 15 min: `ssh root@46.224.154.72 'journalctl -u stealth-indexer-base -u stealth-relayer-base -f'` (no `ALERT`, no restarts).

## 6. Rollback (docs/stealthpay-v5.md section 8)

Never remove v5 from the indexer once it has served it; v5 payments stay ours.

```bash
# 1. page first: redeploy prod-pq (no stealthPayV5) from its worktree
cd /Users/christinakotrutsa/stealth-prod-pq && git checkout prod-pq && PROD_FEE_ON=1 ops/deploy_prod.sh
# 2. pause, then v5 off and appended to STEALTHPAY as a previous contract (one edit serves indexer and relayer)
envset STEALTH_PAY_PAUSE 1
envset STEALTHPAY_V5 off
envset STEALTHPAY 0x110D64f51bA58EA3d8b32a7c104df12Dbe6EBEcf,0xC07f54984AbDa1EF76DaB6F602270B76a04E916d,$V5
ssh root@46.224.154.72 'systemctl restart stealth-indexer-base; sleep 8; systemctl restart stealth-relayer-base; sleep 8
  curl -s 127.0.0.1:3894/stealth-api/relay/stats | python3 -c "import json,sys; d=json.load(sys.stdin); print(d[\"stealthpay\"], d[\"stealthpay_version\"], d[\"pay_enabled\"])"'
#   0x110D...BEcf None False
# 3. after 15 minutes: envset STEALTH_PAY_PAUSE --delete; restart the relayer; stats: v4 None True
```

The new indexer and relayer code stay (they run v4 exactly as before with `STEALTHPAY_V5=off`). Full code rollback only if
the new code itself misbehaves: restore the files of step 3 from `/var/backups/stealth-v5-$TS` and
`base.env.bak-$TS`, restart indexer then relayer, and redeploy prod-pq. Payments made through v5 stay at their stealth
addresses; the old indexer does not see them (re-read with the new code later).
