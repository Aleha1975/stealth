// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Script, console} from "forge-std/Script.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {StealthPayV5} from "../src/StealthPayV5.sol";

/// @notice Deploys StealthPay v5 (constructor: announcer, token): v4 with the freshness latch keyed by (stealth, payer)
///         (docs/stealthpay-v5.md). SIMULATION ONLY BY DEFAULT: with --broadcast the script refuses to run unless
///         V5_DEPLOY_CONFIRM equals "deploy-v5-<chainid>" (e.g. deploy-v5-8453), passed inline on the broadcast command only.
/// audit 1302 L-8: the chain, token and announcer come from a table in this file (Base 8453: USDC, Robinhood Chain 4663: USDG,
///         both with the ERC-5564 announcer); the env values are cross-checks and must equal the table (swapped or wrong values stop it).
///         The two token addresses are this repository's config (server/chains.json): confirm them against the issuers' published
///         addresses before a real deployment.
/// audit 1302 L-9: every check below runs on forge's LOCAL execution of run(), before anything is sent: it proves the constructor
///         arguments, NOT what is on chain. After a broadcast, the on-chain step of docs/stealthpay-v5.md section 8 is mandatory
///         before any config change (code present, VERSION() = 5, TOKEN() and ANNOUNCER() equal to the table, verified source).
/// Env:
///   ANNOUNCER          cross-check: 0x55649E01B5Df198D18D95b5cc5051630cfD45564
///   TOKEN              cross-check: the chain's token from the table
///   EXPECT_CHAIN_ID    cross-check: 8453 or 4663 (wrong --rpc-url protection)
///   DEPLOYER_KEY       optional, read from env only (never argv). Prefer a keystore / hardware signer (--account / --ledger). Unset = simulation.
///   V5_DEPLOY_CONFIRM  required only with --broadcast / --resume (see above)
/// Simulate (sends nothing):
///   ANNOUNCER=0x55649E01B5Df198D18D95b5cc5051630cfD45564 TOKEN=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 EXPECT_CHAIN_ID=8453 \
///   forge script script/DeployStealthPayV5.s.sol --fork-url https://mainnet.base.org --sender 0x000000000000000000000000000000000000dEaD
contract DeployStealthPayV5 is Script {
    address internal constant ANN = 0x55649E01B5Df198D18D95b5cc5051630cfD45564;
    address internal constant USDC_BASE = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    address internal constant USDG_RH = 0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168;

    /// @notice The token of this chain from the table; reverts on any other chain.
    function tokenFor(uint256 chainId) public pure returns (address) {
        if (chainId == 8453) return USDC_BASE;
        if (chainId == 4663) return USDG_RH;
        revert("DeployStealthPayV5: unsupported chain (only 8453 Base and 4663 Robinhood Chain)");
    }

    function run() external returns (StealthPayV5 pay) {
        address token = tokenFor(block.chainid);
        require(vm.envUint("EXPECT_CHAIN_ID") == block.chainid, "DeployStealthPayV5: wrong chain id");
        require(vm.envAddress("ANNOUNCER") == ANN && vm.envAddress("TOKEN") == token, "DeployStealthPayV5: ANNOUNCER / TOKEN do not match this chain's table");
        require(ANN.code.length > 0, "DeployStealthPayV5: no code at the announcer");
        require(token.code.length > 0, "DeployStealthPayV5: no code at the token");
        bool real = vm.isContext(VmSafe.ForgeContext.ScriptBroadcast) || vm.isContext(VmSafe.ForgeContext.ScriptResume);
        if (real) {
            string memory want = string.concat("deploy-v5-", vm.toString(block.chainid));
            require(keccak256(bytes(vm.envOr("V5_DEPLOY_CONFIRM", string("")))) == keccak256(bytes(want)),
                "DeployStealthPayV5: broadcast needs V5_DEPLOY_CONFIRM=deploy-v5-<chainid> (simulation only by default)");
        }
        uint256 pk = vm.envOr("DEPLOYER_KEY", uint256(0));
        if (pk != 0) vm.startBroadcast(pk); else vm.startBroadcast();
        pay = new StealthPayV5(ANN, token);
        vm.stopBroadcast();
        // local simulation checks (audit 1302 L-9): the constructor got the table's values; says nothing about the chain
        require(address(pay.ANNOUNCER()) == ANN && pay.TOKEN() == token, "DeployStealthPayV5: constructor mismatch (simulation)");
        require(pay.VERSION() == 5 && pay.SCHEME_ID() == 1 && pay.PQ_SCHEME_ID() == 0x4C5051, "DeployStealthPayV5: not v5 (simulation)");
        console.log("chainid", block.chainid);
        console.log(real ? "BROADCAST requested; address if the transaction is mined (verify on chain first, docs/stealthpay-v5.md section 8):" : "SIMULATION, would deploy at", address(pay));
        console.log("announcer", ANN);
        console.log("token", token);
    }
}
