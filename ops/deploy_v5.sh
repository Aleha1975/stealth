#!/usr/bin/env bash
# StealthPay v5 deploy wrapper (audit 1305 L-4 / L-5). The ONLY supported way to run script/DeployStealthPayV5.s.sol.
#
#   ops/deploy_v5.sh <deployer env file> simulate                     # sends nothing (forge local simulation against RPC_URL)
#   V5_DEPLOY_CONFIRM=deploy-v5-8453 ops/deploy_v5.sh <file> broadcast # sends the deployment
#   V5_DEPLOY_CONFIRM=deploy-v5-8453 ops/deploy_v5.sh <file> resume    # resends a saved, unmined sequence
#
# - The env file holds DEPLOYER_KEY=, ANNOUNCER=, TOKEN=, EXPECT_CHAIN_ID=. Nothing from it is printed.
#   The key is handed to forge as --private-key (the signer is picked explicitly) and is NOT left in the environment:
#   the script refuses an env DEPLOYER_KEY, which forge would also take from a project .env.
# - `forge script --resume` does not run the script's checks again, so this wrapper refuses resume without the confirm phrase.
# - A broadcast is refused while a saved sequence of an earlier broadcast exists for the chain (move it away after checking it).
# - RPC_URL defaults to the free https://mainnet.base.org.
set -euo pipefail
FORGE=${FORGE:-forge}; CAST=${CAST:-cast}
die() { echo "deploy_v5: $*" >&2; exit 1; }
[ $# -eq 2 ] || die "usage: ops/deploy_v5.sh <deployer env file> simulate|broadcast|resume"
ENVF=$1; MODE=$2
case "$MODE" in simulate|broadcast|resume) ;; *) die "mode must be simulate, broadcast or resume";; esac
[ -r "$ENVF" ] || die "cannot read the env file"
val() { sed -n "s/^$1=//p" "$ENVF" | tail -1 | tr -d "\"' \r"; }
K=$(val DEPLOYER_KEY); ANN=$(val ANNOUNCER); TOK=$(val TOKEN); CID=$(val EXPECT_CHAIN_ID)
[ -n "$K" ] || die "DEPLOYER_KEY missing in the env file"
[ -n "$ANN" ] && [ -n "$TOK" ] && [ -n "$CID" ] || die "ANNOUNCER, TOKEN and EXPECT_CHAIN_ID must be set in the env file"
[ "$CID" = 8453 ] || die "only Base (8453) is supported (Robinhood Chain waits for the USDG fork test, audit 1305 L-6)"
cd "$(dirname "$0")/.."
if [ -f .env ] && grep -q '^ *\(export \)\{0,1\}DEPLOYER_KEY' .env; then die "a project .env sets DEPLOYER_KEY: remove it"; fi
unset DEPLOYER_KEY
RPC=${RPC_URL:-https://mainnet.base.org}
DEP=$("$CAST" wallet address --private-key "$K") || die "the key in the env file is not a valid private key"
echo "deploy_v5: mode $MODE, chain $CID, deployer $DEP, rpc ${RPC%%\?*}"
SAVED=broadcast/DeployStealthPayV5.s.sol/$CID/run-latest.json
if [ "$MODE" != simulate ]; then
  [ "${V5_DEPLOY_CONFIRM:-}" = "deploy-v5-$CID" ] || die "$MODE needs V5_DEPLOY_CONFIRM=deploy-v5-$CID (forge --resume runs no check of its own)"
fi
if [ "$MODE" = broadcast ] && [ -e "$SAVED" ]; then die "$SAVED exists (an earlier broadcast): check it on chain, move it away, then run again"; fi
if [ "$MODE" = resume ] && [ ! -e "$SAVED" ]; then die "nothing to resume ($SAVED missing)"; fi
ARGS=(script script/DeployStealthPayV5.s.sol --rpc-url "$RPC" --private-key "$K")
[ "$MODE" = broadcast ] && ARGS+=(--broadcast)
[ "$MODE" = resume ] && ARGS+=(--resume)
ANNOUNCER=$ANN TOKEN=$TOK EXPECT_CHAIN_ID=$CID EXPECT_DEPLOYER=$DEP "$FORGE" "${ARGS[@]}"
