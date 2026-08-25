#!/usr/bin/env bash
# Fork test for the two PREFLIGHT checks — the failure paths that e2e-fork.sh (happy
# path) never exercises. Same graft technique: real mainnet delegate + DAI bytecode on
# a local Prague anvil.
#
# What this proves that test/preflight.mjs cannot: preflight.mjs hand-encodes the
# CallFailed error and guesses the RPC's error envelope. Here the revert comes from the
# REAL DAI contract, through the REAL delegate, wrapped by a REAL node — so it verifies
# findRevertData()/decodeDelegateRevert() against error shapes we did not author.
#
# It also verifies the central claim literally: the operator's balance is unchanged
# after an aborted run, i.e. no gas was spent.
#
# Prereqs: foundry (anvil/cast), node >=18, network for two `cast code` calls,
#          and `npm i viem@^2.44` in this directory.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PORT=8547
FORK="http://127.0.0.1:$PORT"
PUB="${PUBLIC_RPC:-https://ethereum-rpc.publicnode.com}"
DELEGATE=0x681BcBC1fBc1c8A2f1F5b4A43e6D38c5CA220892
DAI=0x6B175474E89094C44Da98b954EedeAC495271d0F
export DAI

cd "$HERE"
[ -d node_modules/viem ] || npm install viem@^2.44 --silent
cp ../references/recover-template.ts ./recover-template.ts

echo "== fetch real mainnet bytecode =="
cast code "$DELEGATE" --rpc-url "$PUB" > delegate.code
cast code "$DAI"      --rpc-url "$PUB" > dai.code

echo "== start local Prague anvil =="
pkill -f "anvil.*$PORT" 2>/dev/null || true; sleep 1
anvil --hardfork prague --chain-id 1 --port "$PORT" > anvil.log 2>&1 &
ANVIL_PID=$!
trap 'kill $ANVIL_PID 2>/dev/null || true' EXIT
until cast chain-id --rpc-url "$FORK" >/dev/null 2>&1; do sleep 1; done

cast rpc anvil_setCode "$DELEGATE" "$(cat delegate.code)" --rpc-url "$FORK" >/dev/null
cast rpc anvil_setCode "$DAI"      "$(cat dai.code)"      --rpc-url "$FORK" >/dev/null

COMPROMISED_KEY=0x1111111111111111111111111111111111111111111111111111111111111111
export COMPROMISED; COMPROMISED=$(cast wallet address --private-key "$COMPROMISED_KEY")
export SAFE;        SAFE=$(cast wallet address --private-key 0x2222222222222222222222222222222222222222222222222222222222222222)
openssl rand -hex 32 > operator-password.txt && chmod 600 operator-password.txt
rm -rf ./operator-keystore && mkdir -p ./operator-keystore
OPERATOR=$(CAST_PASSWORD="$(cat operator-password.txt)" cast wallet new ./operator-keystore operator 2>&1 | awk '/Address/{print $2}')
cast rpc anvil_setBalance "$COMPROMISED" 0x4563918244F40000 --rpc-url "$FORK" >/dev/null   # 5 ETH
cast rpc anvil_setBalance "$OPERATOR"    0x0DE0B6B3A7640000 --rpc-url "$FORK" >/dev/null   # 1 ETH
REAL_DAI=12345000000000000000000
cast rpc anvil_setStorageAt "$DAI" "$(cast index address "$COMPROMISED" 2)" "$(cast to-uint256 $REAL_DAI)" --rpc-url "$FORK" >/dev/null

export FORK_RPC="$FORK"
fail=0
chk(){ if [ "$1" = "$2" ]; then echo "PASS  $3"; else echo "FAIL  $3 (got '$1' want '$2')"; fail=1; fi; }
contains(){ case "$1" in *"$2"*) echo yes;; *) echo no;; esac }

# ── scenario 1: stale authorization ───────────────────────────────────────────
echo
echo "== scenario 1: stale authorization (nonce moved after signing) =="
export AUTH_HEX; AUTH_HEX=$(cast wallet sign-auth "$DELEGATE" --private-key "$COMPROMISED_KEY" --rpc-url "$FORK")
# the attacker (or anyone) sends a tx from the compromised account -> nonce moves
cast send "$SAFE" --value 1wei --private-key "$COMPROMISED_KEY" --rpc-url "$FORK" >/dev/null
export DAI_AMOUNT=$REAL_DAI
node build-recover.mjs >/dev/null
BAL_BEFORE=$(cast balance "$OPERATOR" --rpc-url "$FORK")
set +e; OUT=$(node --experimental-strip-types recover.ts 2>&1); CODE=$?; set -e
BAL_AFTER=$(cast balance "$OPERATOR" --rpc-url "$FORK")
echo "$OUT" | grep -E "STALE|nonce" | head -4
chk "$([ $CODE -ne 0 ] && echo y || echo n)" "y"                  "stale: aborted"
chk "$(contains "$OUT" "STALE")" "yes"                            "stale: named the cause"
chk "$BAL_AFTER" "$BAL_BEFORE"                                    "stale: NO GAS SPENT (operator balance unchanged)"
chk "$(cast code "$COMPROMISED" --rpc-url "$FORK")" "0x"          "stale: no delegation was installed"

# ── scenario 2: a call in the batch reverts ───────────────────────────────────
echo
echo "== scenario 2: batch would revert (transfer more DAI than the balance) =="
export AUTH_HEX; AUTH_HEX=$(cast wallet sign-auth "$DELEGATE" --private-key "$COMPROMISED_KEY" --rpc-url "$FORK")
export DAI_AMOUNT=99999000000000000000000   # far more than the 12345 actually held
node build-recover.mjs >/dev/null
BAL_BEFORE=$(cast balance "$OPERATOR" --rpc-url "$FORK")
set +e; OUT=$(node --experimental-strip-types recover.ts 2>&1); CODE=$?; set -e
BAL_AFTER=$(cast balance "$OPERATOR" --rpc-url "$FORK")
echo "$OUT" | grep -E "Preflight|reverted|Call #" | head -5
chk "$([ $CODE -ne 0 ] && echo y || echo n)" "y"                            "revert: aborted"
chk "$(contains "$OUT" "NOT broadcasting (no gas spent)")" "yes"            "revert: refused to broadcast"
chk "$(contains "$OUT" "Call #0")" "yes"                                    "revert: decoded a REAL CallFailed from real bytecode"
chk "$(contains "$OUT" "$DAI")" "yes"                                       "revert: named the offending call's target"
chk "$BAL_AFTER" "$BAL_BEFORE"                                              "revert: NO GAS SPENT (operator balance unchanged)"
chk "$(cast code "$COMPROMISED" --rpc-url "$FORK")" "0x"                    "revert: no delegation was installed"

# ── scenario 3: control — fix the batch and it goes through ───────────────────
echo
echo "== scenario 3: control — corrected batch broadcasts and succeeds =="
export DAI_AMOUNT=$REAL_DAI
node build-recover.mjs >/dev/null
set +e; OUT=$(node --experimental-strip-types recover.ts 2>&1); CODE=$?; set -e
echo "$OUT" | grep -E "Preflight|Recovery" | head -4
chk "$CODE" "0"                                                             "control: succeeded"
chk "$(contains "$OUT" "Preflight 2/2 (dry-run simulation): OK")" "yes"     "control: simulation really ran (not skipped)"
chk "$(cast call "$DAI" 'balanceOf(address)(uint256)' "$SAFE" --rpc-url "$FORK" | awk '{print $1}')" "$REAL_DAI" "control: DAI landed in the safe wallet"

echo
[ "$fail" = "0" ] && echo "PREFLIGHT E2E PASSED" || { echo "PREFLIGHT E2E FAILED"; exit 1; }
